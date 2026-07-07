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
	"context"
	"crypto"

	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/ca/hybrid"
	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/sigstore/pkg/signature"
)

// MTCBaseCA issues X.509 certificates where signatureAlgorithm = OIDAlgMTCProof
// and signatureValue = MTCProof. The cert chain and issuer identity come from the
// wrapped SignerWithChain; the BatchSigner performs the actual signing.
type MTCBaseCA struct {
	BaseCA
	batchSigner signature.BatchSigner
}

// NewMTCBaseCA creates an MTCBaseCA that issues MTC-primary certificates.
func NewMTCBaseCA(signerWithChain ca.SignerWithChain, batchSigner signature.BatchSigner) (*MTCBaseCA, error) {
	return &MTCBaseCA{
		BaseCA:      BaseCA{SignerWithChain: signerWithChain},
		batchSigner: batchSigner,
	}, nil
}

// CreateCertificate issues a certificate with signatureAlgorithm = OIDAlgMTCProof.
func (m *MTCBaseCA) CreateCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*ca.CodeSigningCertificate, error) {
	cert, err := ca.MakeX509(ctx, principal, publicKey)
	if err != nil {
		return nil, err
	}
	certChain, _ := m.GetSignerWithChain()
	finalDER, err := hybrid.BuildMTCPrimaryCert(cert, certChain[0], publicKey, m.batchSigner)
	if err != nil {
		return nil, err
	}
	return ca.CreateCSCFromDER(finalDER, certChain)
}

var _ ca.CertificateAuthority = (*MTCBaseCA)(nil)
