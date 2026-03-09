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

// CreateCertificate implements CertificateAuthority by creating an ITU-T X.509
// (2019) hybrid certificate with both primary and alternative signatures following
// ITU-T X.509 (2019) Annex K.
func (hca *HybridBaseCA) CreateCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate template: %w", err)
	}

	certChain, primarySigner := hca.GetSignerWithChain()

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

// GetAltPublicKey returns the alternative public key used for hybrid certificates.
func (hca *HybridBaseCA) GetAltPublicKey() (crypto.PublicKey, error) {
	return hca.AltPublicKey, nil
}

// GetAltAlgorithm returns the name of the alternative signature algorithm.
func (hca *HybridBaseCA) GetAltAlgorithm() string {
	return hca.AltAlgorithm
}

// Ensure HybridBaseCA implements CertificateAuthority interface
var _ ca.CertificateAuthority = (*HybridBaseCA)(nil)
