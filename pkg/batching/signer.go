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
)

// SubtreeSigner signs Merkle subtree roots for batch protection.
type SubtreeSigner interface {
	// SignSubtree signs a subtree root hash.
	SignSubtree(subtreeRoot []byte, treeSize int64, logID []byte) ([]byte, error)

	// PublicKey returns the public key in standard crypto.PublicKey format.
	PublicKey() (crypto.PublicKey, error)

	// Algorithm returns the algorithm identifier
	Algorithm() string

	// KeyHint returns the first 4 bytes of SHA-256(public key) for key identification.
	KeyHint() []byte
}
