// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package baseca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/ca/hybrid"
	"github.com/sigstore/fulcio/pkg/identity"
)

// HybridBaseCA extends BaseCA with ITU-T X.509 (2019) hybrid certificate support.
// It creates certificates with both a primary signature and an alternative signature
// from a different algorithm.
type HybridBaseCA struct {
	BaseCA
	// AltSigner is the signer for the alternative signature algorithm
	AltSigner crypto.Signer
	// AltPublicKey is the public key for the alternative signature
	AltPublicKey crypto.PublicKey
	// AltAlgorithm is the name of the alternative algorithm (e.g., "ML-DSA-65")
	AltAlgorithm string
}

// NewHybridBaseCA creates a new HybridBaseCA with both primary and alternative signers.
func NewHybridBaseCA(signerWithChain ca.SignerWithChain, altSigner crypto.Signer, altAlgorithm string) (*HybridBaseCA, error) {
	if altSigner == nil {
		return nil, fmt.Errorf("alternative signer is required for hybrid CA")
	}

	altPublicKey := altSigner.Public()
	if altPublicKey == nil {
		return nil, fmt.Errorf("failed to get public key from alternative signer")
	}

	return &HybridBaseCA{
		BaseCA: BaseCA{
			SignerWithChain: signerWithChain,
		},
		AltSigner:    altSigner,
		AltPublicKey: altPublicKey,
		AltAlgorithm: altAlgorithm,
	}, nil
}

// CreateHybridCertificate creates a certificate with both primary and alternative
// signatures following ITU-T X.509 (2019) Annex K.
func (hca *HybridBaseCA) CreateHybridCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	// Create the certificate template
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate template: %w", err)
	}

	certChain, primarySigner := hca.GetSignerWithChain()

	// Create hybrid certificate with both signatures
	finalCertBytes, err := hybrid.CreateHybridCertificate(
		cert,
		certChain[0],
		publicKey,
		primarySigner,
		hca.AltPublicKey,
		hca.AltSigner,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create hybrid certificate: %w", err)
	}

	return ca.CreateCSCFromDER(finalCertBytes, certChain)
}

// CreateHybridPrecertificate creates a precertificate with hybrid extensions
// for submission to Certificate Transparency logs.
func (hca *HybridBaseCA) CreateHybridPrecertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningPreCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate template: %w", err)
	}

	certChain, primarySigner := hca.GetSignerWithChain()

	// Add CT poison extension for precertificate
	cert.ExtraExtensions = append(cert.ExtraExtensions, pkix.Extension{
		Id:       OIDExtensionCTPoison,
		Critical: true,
		Value:    asn1.NullBytes,
	})

	// Create hybrid certificate with both signatures
	finalCertBytes, err := hybrid.CreateHybridCertificate(
		cert,
		certChain[0],
		publicKey,
		primarySigner,
		hca.AltPublicKey,
		hca.AltSigner,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create hybrid precertificate: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(finalCertBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse hybrid precertificate: %w", err)
	}

	return &ca.CodeSigningPreCertificate{
		PreCert:    parsedCert,
		CertChain:  certChain,
		PrivateKey: primarySigner,
	}, nil
}

// IssueFinalHybridCertificate issues the final hybrid certificate after receiving
// the SCT from the CT log.
func (hca *HybridBaseCA) IssueFinalHybridCertificate(ctx context.Context, precert *ca.CodeSigningPreCertificate, sctExt pkix.Extension) (*ca.CodeSigningCertificate, error) {
	// Build a new certificate template from the precert, removing poison and adding SCT
	cert := &x509.Certificate{
		SerialNumber:          precert.PreCert.SerialNumber,
		Subject:               precert.PreCert.Subject,
		NotBefore:             precert.PreCert.NotBefore,
		NotAfter:              precert.PreCert.NotAfter,
		KeyUsage:              precert.PreCert.KeyUsage,
		ExtKeyUsage:           precert.PreCert.ExtKeyUsage,
		BasicConstraintsValid: precert.PreCert.BasicConstraintsValid,
		IsCA:                  precert.PreCert.IsCA,
		EmailAddresses:        precert.PreCert.EmailAddresses,
		URIs:                  precert.PreCert.URIs,
	}

	// Copy extensions except CT poison and existing hybrid extensions
	for _, ext := range precert.PreCert.Extensions {
		if !ext.Id.Equal(OIDExtensionCTPoison) &&
			!ext.Id.Equal(hybrid.OIDSubjectAltPublicKeyInfo) &&
			!ext.Id.Equal(hybrid.OIDAlternativeSignatureAlgorithm) &&
			!ext.Id.Equal(hybrid.OIDAlternativeSignatureValue) {
			cert.ExtraExtensions = append(cert.ExtraExtensions, ext)
		}
	}

	// Add SCT extension
	cert.ExtraExtensions = append(cert.ExtraExtensions, sctExt)

	// Create final hybrid certificate with fresh signatures
	finalCertBytes, err := hybrid.CreateHybridCertificate(
		cert,
		precert.CertChain[0],
		precert.PreCert.PublicKey,
		precert.PrivateKey,
		hca.AltPublicKey,
		hca.AltSigner,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create final hybrid certificate: %w", err)
	}

	return ca.CreateCSCFromDER(finalCertBytes, precert.CertChain)
}

// GetAltPublicKey returns the alternative public key used for hybrid certificates.
func (hca *HybridBaseCA) GetAltPublicKey() (crypto.PublicKey, error) {
	return hca.AltPublicKey, nil
}

// GetAltAlgorithm returns the name of the alternative signature algorithm.
func (hca *HybridBaseCA) GetAltAlgorithm() string {
	return hca.AltAlgorithm
}

// CreateCertificate creates a regular (non-hybrid) certificate.
// This implements the CertificateAuthority interface.
func (hca *HybridBaseCA) CreateCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, err
	}

	certChain, privateKey := hca.GetSignerWithChain()

	finalCertBytes, err := x509.CreateCertificate(rand.Reader, cert, certChain[0], publicKey, privateKey)
	if err != nil {
		return nil, err
	}

	return ca.CreateCSCFromDER(finalCertBytes, certChain)
}

// Ensure HybridBaseCA implements HybridCA interface
var _ ca.HybridCA = (*HybridBaseCA)(nil)
