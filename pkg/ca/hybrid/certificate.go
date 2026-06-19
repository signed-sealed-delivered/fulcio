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

package hybrid

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// CreateHybridCertificate creates an X.509 certificate with ITU-T X.509 (2019)
// dual-key extensions (non-CT path). For the embedded-SCT path, the pre-cert is built
// by BaseCA and IssueFinalCertificate adds AltSignatureValue inline after the SCT.
func CreateHybridCertificate(template *x509.Certificate, parent *x509.Certificate, publicKey crypto.PublicKey,
	altPublicKey crypto.PublicKey, primarySigner crypto.Signer, altSigner crypto.Signer) ([]byte, error) {
	if template == nil {
		return nil, fmt.Errorf("certificate template is required")
	}
	if parent == nil {
		return nil, fmt.Errorf("parent certificate is required")
	}
	if primarySigner == nil {
		return nil, fmt.Errorf("primary signer is required")
	}
	if altSigner == nil {
		return nil, fmt.Errorf("alternative signer is required")
	}

	if altPublicKey != nil {
		ext, err := ca.SubjectAltPublicKeyInfoExtension(altPublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create SubjectAltPublicKeyInfo: %w", err)
		}
		template.ExtraExtensions = append(template.ExtraExtensions, ext)
	}

	altSigAlg, err := createAltSignatureAlgorithm(altSigner.Public())
	if err != nil {
		return nil, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:    cryptoutils.OIDAlternativeSignatureAlgorithm,
		Value: altSigAlg,
	})

	preTBSBytes, err := buildPreTBSCertificate(template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to build pre-TBS certificate: %w", err)
	}

	altSignature, err := signWithKey(altSigner, preTBSBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create alternative signature: %w", err)
	}

	altSigValue, err := asn1.Marshal(asn1.BitString{
		Bytes:     altSignature,
		BitLength: len(altSignature) * 8,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AltSignatureValue: %w", err)
	}

	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:    cryptoutils.OIDAlternativeSignatureValue,
		Value: altSigValue,
	})

	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	return certDER, nil
}

// VerifyHybridSignature verifies the alternative signature in a hybrid certificate.
func VerifyHybridSignature(cert *x509.Certificate, altPublicKey crypto.PublicKey) error {
	hybridExts, err := ParseHybridExtensions(cert)
	if err != nil {
		return fmt.Errorf("failed to parse hybrid extensions: %w", err)
	}

	if !hybridExts.IsComplete() {
		return fmt.Errorf("certificate does not have complete hybrid extensions")
	}

	preTBS, err := cryptoutils.BuildPreTBSCertificate(cert)
	if err != nil {
		return fmt.Errorf("failed to build pre-TBS for verification: %w", err)
	}

	verifier, err := signature.LoadDefaultVerifier(altPublicKey)
	if err != nil {
		return fmt.Errorf("failed to load verifier: %w", err)
	}

	if err := verifier.VerifySignature(bytes.NewReader(hybridExts.AltSignatureValue), bytes.NewReader(preTBS)); err != nil {
		return fmt.Errorf("alternative signature verification failed: %w", err)
	}

	return nil
}

func createAltSignatureAlgorithm(altPubKey crypto.PublicKey) ([]byte, error) {
	oid, err := getAlgorithmOID(altPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm OID: %w", err)
	}

	alg := cryptoutils.AlternativeSignatureAlgorithm{
		Algorithm: oid,
	}

	return asn1.Marshal(alg)
}

func getAlgorithmOID(pubKey crypto.PublicKey) (asn1.ObjectIdentifier, error) {
	algDetails, err := signature.GetDefaultAlgorithmDetails(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm details: %w", err)
	}

	oid := algDetails.GetOID()
	if oid == nil {
		return nil, fmt.Errorf("no OID defined for algorithm: %v", algDetails.GetSignatureAlgorithm())
	}

	return oid, nil
}

// buildPreTBSCertificate creates a temporary certificate to extract the TBS bytes
// for the alternative signature (without the AltSignatureValue extension).
func buildPreTBSCertificate(template *x509.Certificate, parent *x509.Certificate, publicKey crypto.PublicKey,
	primarySigner crypto.Signer) ([]byte, error) {
	tempCertDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(tempCertDER)
	if err != nil {
		return nil, err
	}

	return cert.RawTBSCertificate, nil
}

// AltSignatureAlgorithmExtension returns the AltSignatureAlgorithm extension (OID 2.5.29.73)
// for inclusion in a pre-certificate so the CT log commits to the CA's alt algorithm.
func AltSignatureAlgorithmExtension(altPubKey crypto.PublicKey) (pkix.Extension, error) {
	value, err := createAltSignatureAlgorithm(altPubKey)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}
	return pkix.Extension{Id: cryptoutils.OIDAlternativeSignatureAlgorithm, Value: value}, nil
}

func signWithKey(signer crypto.Signer, data []byte) ([]byte, error) {
	sigSigner, err := signature.LoadDefaultSigner(signer)
	if err != nil {
		return nil, fmt.Errorf("failed to load signer: %w", err)
	}

	return sigSigner.SignMessage(bytes.NewReader(data))
}

