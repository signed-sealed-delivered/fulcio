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

package hybrid

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
)

// SubjectAltPublicKeyInfo represents the SubjectPublicKeyInfo structure
// as defined in RFC 5280. It is used to encode the CA's alternative
// public key in the subjectAltPublicKeyInfo extension (OID 2.5.29.72).
type SubjectAltPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// AlternativeSignatureAlgorithm represents the AlgorithmIdentifier structure
// for the alternative signature algorithm. It is used in the
// altSignatureAlgorithm extension (OID 2.5.29.73).
type AlternativeSignatureAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// AlternativeSignatureValue represents the BIT STRING containing the
// alternative signature. It is used in the altSignatureValue extension
// (OID 2.5.29.74).
type AlternativeSignatureValue struct {
	Signature asn1.BitString
}

// HybridSignerWithChain extends SignerWithChain with alternative signing capability.
type HybridSignerWithChain interface {
	// GetSignerWithChain returns the classical certificate chain and signer.
	GetSignerWithChain() ([]*x509.Certificate, crypto.Signer)

	// GetAltSignerWithChain returns the alternative public key (for embedding in certs)
	// and the alternative signer (for creating alternative signatures).
	GetAltSignerWithChain() (crypto.PublicKey, crypto.Signer, error)

	// GetAltAlgorithm returns the alternative algorithm name (e.g., "ML-DSA-65", "ML-DSA-87").
	GetAltAlgorithm() string
}

// HybridCertificate represents an X.509 certificate with hybrid (classical + alternative) signatures.
type HybridCertificate struct {
	// Certificate is the final X.509 certificate with all hybrid extensions
	Certificate *x509.Certificate

	// ClassicalSignature is the standard X.509 signature (e.g., ECDSA)
	ClassicalSignature []byte

	// AltSignature is the alternative signature (e.g., ML-DSA)
	AltSignature []byte

	// AltAlgorithm is the algorithm used for the alternative signature
	AltAlgorithm string

	// AltPublicKey is the CA's alternative public key
	AltPublicKey crypto.PublicKey
}

// HybridExtensions contains the parsed ITU-T X.509 (2019) hybrid extensions
// from a certificate.
type HybridExtensions struct {
	// SubjectAltPublicKeyInfo contains the CA's alternative public key (OID 2.5.29.72)
	SubjectAltPublicKeyInfo *SubjectAltPublicKeyInfo

	// AltSignatureAlgorithm identifies the alternative signature algorithm (OID 2.5.29.73)
	AltSignatureAlgorithm *AlternativeSignatureAlgorithm

	// AltSignatureValue contains the alternative signature (OID 2.5.29.74)
	AltSignatureValue []byte

	// HasHybridExtensions indicates whether any hybrid extensions were found
	HasHybridExtensions bool
}

// ParseHybridExtensions extracts ITU hybrid extensions from a certificate.
func ParseHybridExtensions(cert *x509.Certificate) (*HybridExtensions, error) {
	result := &HybridExtensions{}

	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(OIDSubjectAltPublicKeyInfo):
			var spki SubjectAltPublicKeyInfo
			if _, err := asn1.Unmarshal(ext.Value, &spki); err != nil {
				return nil, err
			}
			result.SubjectAltPublicKeyInfo = &spki
			result.HasHybridExtensions = true

		case ext.Id.Equal(OIDAlternativeSignatureAlgorithm):
			var alg AlternativeSignatureAlgorithm
			if _, err := asn1.Unmarshal(ext.Value, &alg); err != nil {
				return nil, err
			}
			result.AltSignatureAlgorithm = &alg
			result.HasHybridExtensions = true

		case ext.Id.Equal(OIDAlternativeSignatureValue):
			var sig asn1.BitString
			if _, err := asn1.Unmarshal(ext.Value, &sig); err != nil {
				return nil, err
			}
			result.AltSignatureValue = sig.Bytes
			result.HasHybridExtensions = true
		}
	}

	return result, nil
}

// IsComplete returns true if all three hybrid extensions are present.
func (h *HybridExtensions) IsComplete() bool {
	return h.SubjectAltPublicKeyInfo != nil &&
		h.AltSignatureAlgorithm != nil &&
		len(h.AltSignatureValue) > 0
}
