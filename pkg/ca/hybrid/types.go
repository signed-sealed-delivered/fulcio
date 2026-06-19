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
	"crypto"
	"crypto/x509"
	"encoding/asn1"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// HybridExtensions contains the CA-side ITU-T X.509 (2019) dual-key extensions.
// SubjectAltPublicKeyInfo (the subject's alt key, OID 2.5.29.72) is not included
// here; use GetEmbeddedAltPublicKey to retrieve it directly from the certificate.
type HybridExtensions struct {
	// AltSignatureAlgorithm identifies the alternative signature algorithm (OID 2.5.29.73)
	AltSignatureAlgorithm *cryptoutils.AlternativeSignatureAlgorithm

	// AltSignatureValue contains the alternative signature (OID 2.5.29.74)
	AltSignatureValue []byte

	// HasHybridExtensions indicates whether any CA dual-key extensions were found
	HasHybridExtensions bool
}

// ParseHybridExtensions extracts the CA-side dual-key extensions from a certificate.
// It covers AltSignatureAlgorithm (2.5.29.73) and AltSignatureValue (2.5.29.74).
func ParseHybridExtensions(cert *x509.Certificate) (*HybridExtensions, error) {
	result := &HybridExtensions{}

	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(cryptoutils.OIDAlternativeSignatureAlgorithm):
			var alg cryptoutils.AlternativeSignatureAlgorithm
			if _, err := asn1.Unmarshal(ext.Value, &alg); err != nil {
				return nil, err
			}
			result.AltSignatureAlgorithm = &alg
			result.HasHybridExtensions = true

		case ext.Id.Equal(cryptoutils.OIDAlternativeSignatureValue):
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

// IsComplete returns true if the CA-side extensions required to verify the
// alternative signature are present.
func (h *HybridExtensions) IsComplete() bool {
	return h.AltSignatureAlgorithm != nil &&
		len(h.AltSignatureValue) > 0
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
