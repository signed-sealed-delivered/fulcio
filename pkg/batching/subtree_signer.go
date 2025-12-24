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

package batching

import (
	"crypto"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/mtc"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// SubtreeSignerImpl implements SubtreeSigner
type SubtreeSignerImpl struct {
	signer       crypto.Signer
	publicKey    crypto.PublicKey
	algorithm    string
	keyHint      []byte
	hashFunction crypto.Hash
}

// NewSubtreeSigner creates a new signer from any crypto.Signer.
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

	keyHint, err := cryptoutils.ComputeKeyHintBytes(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute key hint: %w", err)
	}

	return &SubtreeSignerImpl{
		signer:       signer,
		publicKey:    publicKey,
		algorithm:    algorithm,
		keyHint:      keyHint,
		hashFunction: hashFunction,
	}, nil
}

// SignSubtree signs a subtree root hash.
func (s *SubtreeSignerImpl) SignSubtree(subtreeRoot []byte, treeSize int64, logID []byte) ([]byte, error) {
	message, err := mtc.ConstructSubtreeMessage(subtreeRoot, treeSize, logID)
	if err != nil {
		return nil, fmt.Errorf("failed to construct subtree message: %w", err)
	}

	if s.hashFunction == crypto.Hash(0) {
		signature, err := s.signer.Sign(nil, message, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("signing failed: %w", err)
		}
		return signature, nil
	} else {
		hasher := s.hashFunction.New()
		hasher.Write(message)
		digest := hasher.Sum(nil)

		signature, err := s.signer.Sign(nil, digest, s.hashFunction)
		if err != nil {
			return nil, fmt.Errorf("signing failed: %w", err)
		}

		return signature, nil
	}
}

// PublicKey returns the public key.
func (s *SubtreeSignerImpl) PublicKey() (crypto.PublicKey, error) {
	return s.publicKey, nil
}

// Algorithm returns the algorithm identifier.
func (s *SubtreeSignerImpl) Algorithm() string {
	return s.algorithm
}

// KeyHint returns the first 4 bytes of SHA-256(public key).
func (s *SubtreeSignerImpl) KeyHint() []byte {
	return s.keyHint
}
