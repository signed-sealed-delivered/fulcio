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
	"context"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
)

// RekorClient is the interface for interacting with Rekor transparency log.
type RekorClient interface {
	// UploadBatch uploads a single hashedrekord entry representing the entire batch.
	// The hashedrekord contains the hash of the composite message (subtreeRoot || treeSize || logID)
	// and signature over that hash.
	// The hashAlgorithm parameter specifies which hash function was used ("sha256", "sha384", or "sha512").
	// The returned BatchRekorEntry includes the inclusion proof with a checkpoint that
	// is atomically consistent with the proof's root hash and tree size.
	UploadBatch(ctx context.Context, hashValue []byte, hashAlgorithm string, signature []byte, publicKey []byte) (*BatchRekorEntry, error)

	// GetLogID returns the transparency log identifier.
	GetLogID() []byte
}

// BatchRekorEntry represents a batch's Rekor entry with inclusion proof.
type BatchRekorEntry struct {
	LogIndex                        int64
	InclusionProof                  *protobuf.InclusionProof
	IntegratedTime                  int64
	SignedEntryTimestamp            []byte
	AdditionalSignedEntryTimestamps []*protobuf.AdditionalSignedEntryTimestamp
}
