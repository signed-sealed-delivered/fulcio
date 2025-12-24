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

package ca

import (
	"crypto"
	"crypto/sha256"
	"fmt"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// HashPublicKey computes SHA-256(DER encoded public key).
func HashPublicKey(publicKey crypto.PublicKey) ([]byte, error) {
	pkixBytes, err := cryptoutils.MarshalPublicKeyToDER(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key to DER: %w", err)
	}

	hash := sha256.Sum256(pkixBytes)
	return hash[:], nil
}
