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

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// SubtreeSigningParams holds the parameters for signing a Merkle subtree.
type SubtreeSigningParams struct {
	SubtreeRoot        []byte
	Start, End         int64
	LogID              []byte // commitment log identifier
	MonitoringLogID    []byte // monitoring log identifier
	MonitoringLogIndex int64  // log index of the rhmtcmonitoring entry
	MonitoringLeafHash []byte // RFC 6962 leaf hash of the rhmtcmonitoring entry
}

// SubtreeSigner signs Merkle subtree roots for batch protection.
type SubtreeSigner interface {
	// SignSubtree signs nativeHash(ConstructSubtreeMessage(params)) using the
	// algorithm's native hash.
	SignSubtree(params SubtreeSigningParams) ([]byte, error)

	// PublicKey returns the public key in standard crypto.PublicKey format.
	PublicKey() (crypto.PublicKey, error)

	// Algorithm returns the algorithm identifier.
	Algorithm() string

	// CosignerKey returns the key's identity, providing both the full 32-byte
	// cosigner_id and the 4-byte key_hint.
	CosignerKey() *cryptoutils.RHKeyIdentity

	// HashFunction returns the native hash function for this signer's algorithm.
	// Returns crypto.Hash(0) for algorithms that sign raw bytes (Ed25519, ML-DSA).
	HashFunction() crypto.Hash
}
