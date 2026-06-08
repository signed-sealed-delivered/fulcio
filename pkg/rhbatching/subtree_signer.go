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

package rhbatching

import (
	"crypto"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// SubtreeSignerImpl implements SubtreeSigner
type SubtreeSignerImpl struct {
	signer       crypto.Signer
	publicKey    crypto.PublicKey
	algorithm    string
	cosignerKey  *cryptoutils.RHKeyIdentity
	hashFunction crypto.Hash
}

// NewSubtreeSigner creates a new SubtreeSigner from any crypto.Signer.
func NewSubtreeSigner(signer crypto.Signer) (*SubtreeSignerImpl, error) {
	if signer == nil {
		return nil, fmt.Errorf("signer cannot be nil")
	}

	publicKey := signer.Public()
	if publicKey == nil {
		return nil, fmt.Errorf("signer must have a valid public key")
	}

	algorithmDetails, err := signature.GetDefaultAlgorithmDetails(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to detect algorithm: %w", err)
	}
	algorithm := algorithmDetails.GetSignatureAlgorithm().String()
	hashFunction := algorithmDetails.GetHashType()

	cosignerKey, err := cryptoutils.NewRHKeyIdentity(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute cosigner key: %w", err)
	}

	return &SubtreeSignerImpl{
		signer:       signer,
		publicKey:    publicKey,
		algorithm:    algorithm,
		cosignerKey:  cosignerKey,
		hashFunction: hashFunction,
	}, nil
}

// SignSubtree constructs the 200-byte MTCSubtreeSignatureInput (including
// monitoring binding fields) and signs it.
func (s *SubtreeSignerImpl) SignSubtree(params SubtreeSigningParams) ([]byte, error) {
	message, err := rhmtc.ConstructSubtreeMessage(
		params.SubtreeRoot, params.Start, params.End,
		s.cosignerKey.ID(), params.LogID,
		params.MonitoringLogID, params.MonitoringLogIndex, params.MonitoringLeafHash,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to construct subtree message: %w", err)
	}

	var toSign []byte
	var opts crypto.SignerOpts
	if s.hashFunction == crypto.Hash(0) {
		toSign = message
		opts = crypto.Hash(0)
	} else {
		h := s.hashFunction.New()
		h.Write(message)
		toSign = h.Sum(nil)
		opts = s.hashFunction
	}

	sig, err := s.signer.Sign(nil, toSign, opts)
	if err != nil {
		return nil, fmt.Errorf("signing failed: %w", err)
	}
	return sig, nil
}

// HashFunction returns the native hash function for this signer's algorithm.
func (s *SubtreeSignerImpl) HashFunction() crypto.Hash {
	return s.hashFunction
}

// PublicKey returns the cosigner's public key.
func (s *SubtreeSignerImpl) PublicKey() (crypto.PublicKey, error) {
	return s.publicKey, nil
}

// Algorithm returns the algorithm identifier string.
func (s *SubtreeSignerImpl) Algorithm() string {
	return s.algorithm
}

// CosignerKey returns the key identity providing cosigner_id and key_hint.
func (s *SubtreeSignerImpl) CosignerKey() *cryptoutils.RHKeyIdentity {
	return s.cosignerKey
}
