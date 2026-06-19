// Copyright 2026 The Sigstore Authors.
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
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	ct "github.com/google/certificate-transparency-go"
	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/ca/hybrid"
	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// HybridBaseCA extends BaseCA with ITU-T X.509 (2019) dual-key certificate support.
// The CA cert itself must be a dual-key cert whose SubjectAltPublicKeyInfo extension
// holds the CA's alternative public key; the AltSigner is the corresponding private key.
type HybridBaseCA struct {
	BaseCA
	AltSigner crypto.Signer
}

// NewHybridBaseCA creates a new HybridBaseCA with both primary and alternative signers.
// It validates that the primary CA cert carries a SubjectAltPublicKeyInfo extension
// whose public key matches altSigner, and that the cert's AltSignatureValue is valid.
func NewHybridBaseCA(signerWithChain ca.SignerWithChain, altSigner crypto.Signer) (*HybridBaseCA, error) {
	if altSigner == nil {
		return nil, errors.New("alternative signer is required for dual-key CA")
	}
	if altSigner.Public() == nil {
		return nil, errors.New("failed to get public key from alternative signer")
	}

	certs, _ := signerWithChain.GetSignerWithChain()
	if len(certs) == 0 {
		return nil, errors.New("CA cert chain is empty")
	}
	caCert := certs[0]

	embeddedAltKey, err := cryptoutils.GetEmbeddedAltPublicKey(caCert)
	if err != nil {
		return nil, fmt.Errorf("CA cert is not a dual-key cert (missing SubjectAltPublicKeyInfo): %w", err)
	}
	if err := hybrid.VerifyHybridSignature(caCert, embeddedAltKey); err != nil {
		return nil, fmt.Errorf("CA cert alternative signature is invalid: %w", err)
	}
	embeddedDER, err := cryptoutils.MarshalPublicKeyToDER(embeddedAltKey)
	if err != nil {
		return nil, fmt.Errorf("marshalling embedded alt public key: %w", err)
	}
	loadedDER, err := cryptoutils.MarshalPublicKeyToDER(altSigner.Public())
	if err != nil {
		return nil, fmt.Errorf("marshalling alt signer public key: %w", err)
	}
	if !bytes.Equal(embeddedDER, loadedDER) {
		return nil, errors.New("alt signer public key does not match SubjectAltPublicKeyInfo in CA cert")
	}

	return &HybridBaseCA{
		BaseCA:    BaseCA{SignerWithChain: signerWithChain},
		AltSigner: altSigner,
	}, nil
}

// CreateCertificate issues a dual-signed certificate with no subject alternative key.
func (hca *HybridBaseCA) CreateCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	return hca.CreateDualKeyCertificate(ctx, principal, publicKey, nil)
}

// CreatePrecertificate overrides BaseCA to ensure HybridBaseCA.CreateDualKeyPrecertificate
// is called (adds AltSignatureAlgorithm to the TBS).
func (hca *HybridBaseCA) CreatePrecertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningPreCertificate, error) {
	return hca.CreateDualKeyPrecertificate(ctx, principal, publicKey, nil)
}

// CreateDualKeyCertificate implements DualKeyCertificateAuthority by creating an
// ITU-T X.509 (2019) clause 9.8 dual-key certificate.
func (hca *HybridBaseCA) CreateDualKeyCertificate(ctx context.Context, principal identity.Principal, publicKey, altPublicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate template: %w", err)
	}

	certChain, primarySigner := hca.GetSignerWithChain()

	finalCertBytes, err := hybrid.CreateHybridCertificate(cert, certChain[0], publicKey, altPublicKey, primarySigner, hca.AltSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create dual-key certificate: %w", err)
	}

	return ca.CreateCSCFromDER(finalCertBytes, certChain)
}

// CreateDualKeyPrecertificate creates a pre-certificate for CT log submission.
// It includes SubjectAltPublicKeyInfo and AltSignatureAlgorithm in the TBS so the
// CT log commits to both.
func (hca *HybridBaseCA) CreateDualKeyPrecertificate(ctx context.Context, principal identity.Principal, publicKey, altPublicKey crypto.PublicKey) (*ca.CodeSigningPreCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate template: %w", err)
	}

	if altPublicKey != nil {
		ext, err := ca.SubjectAltPublicKeyInfoExtension(altPublicKey)
		if err != nil {
			return nil, err
		}
		cert.ExtraExtensions = append(cert.ExtraExtensions, ext)
	}

	algExt, err := hybrid.AltSignatureAlgorithmExtension(hca.AltSigner.Public())
	if err != nil {
		return nil, fmt.Errorf("failed to create AltSignatureAlgorithm extension: %w", err)
	}
	cert.ExtraExtensions = append(cert.ExtraExtensions, algExt)
	cert.ExtraExtensions = append(cert.ExtraExtensions, pkix.Extension{
		Id: ca.OIDExtensionCTPoison, Critical: true, Value: asn1.NullBytes,
	})

	certChain, primarySigner := hca.GetSignerWithChain()
	preCertBytes, err := x509.CreateCertificate(rand.Reader, cert, certChain[0], publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create pre-certificate: %w", err)
	}

	csc, err := ca.CreateCSCFromDER(preCertBytes, certChain)
	if err != nil {
		return nil, err
	}

	return &ca.CodeSigningPreCertificate{
		PreCert:    csc.FinalCertificate,
		CertChain:  csc.FinalChain,
		PrivateKey: primarySigner,
	}, nil
}

// IssueFinalCertificate strips CT poison, embeds the SCT, then adds AltSignatureValue
// over the resulting TBS (which includes the SCT) before primary-signing. Both the
// alternative and primary signatures therefore cover the SCT.
func (hca *HybridBaseCA) IssueFinalCertificate(_ context.Context, precert *ca.CodeSigningPreCertificate, sct *ct.SignedCertificateTimestamp) (*ca.CodeSigningCertificate, error) {
	exts, err := buildFinalExtensions(precert, sct)
	if err != nil {
		return nil, err
	}

	cert := precert.PreCert
	cert.ExtraExtensions = exts
	certChain, primarySigner := hca.GetSignerWithChain()

	tempDER, err := x509.CreateCertificate(rand.Reader, cert, certChain[0], precert.PreCert.PublicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to build pre-TBS: %w", err)
	}
	tempCert, err := x509.ParseCertificate(tempDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse pre-TBS certificate: %w", err)
	}

	// Sign TBS with the alternative key.
	altSigner, err := signature.LoadDefaultSigner(hca.AltSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to load alt signer: %w", err)
	}
	altSig, err := altSigner.SignMessage(bytes.NewReader(tempCert.RawTBSCertificate))
	if err != nil {
		return nil, fmt.Errorf("failed to create alternative signature: %w", err)
	}
	altSigValue, err := asn1.Marshal(asn1.BitString{Bytes: altSig, BitLength: len(altSig) * 8})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AltSignatureValue: %w", err)
	}
	cert.ExtraExtensions = append(cert.ExtraExtensions, pkix.Extension{
		Id:    cryptoutils.OIDAlternativeSignatureValue,
		Value: altSigValue,
	})

	// Primary sign covers the complete TBS including AltSignatureValue.
	finalDER, err := x509.CreateCertificate(rand.Reader, cert, certChain[0], precert.PreCert.PublicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create final certificate: %w", err)
	}

	return ca.CreateCSCFromDER(finalDER, precert.CertChain)
}

var _ ca.DualKeyCertificateAuthority = (*HybridBaseCA)(nil)
var _ ca.DualKeyEmbeddedSCTCA = (*HybridBaseCA)(nil)
