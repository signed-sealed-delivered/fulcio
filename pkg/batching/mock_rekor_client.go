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

// mockRekorClient is a mock implementation for testing.
type mockRekorClient struct {
	logID []byte
}

// NewMockRekorClient creates a mock Rekor client for testing.
func NewMockRekorClient() *mockRekorClient {
	return &mockRekorClient{
		logID: make([]byte, 32),
	}
}

// UploadBatch mocks uploading a batch to Rekor.
func (m *mockRekorClient) UploadBatch(ctx context.Context, hashValue []byte, hashAlgorithm string, signature []byte, publicKey []byte) (*BatchRekorEntry, error) {
	return &BatchRekorEntry{
		LogIndex: 123,
		InclusionProof: &protobuf.InclusionProof{
			LogIndex: 123,
			TreeSize: 1000,
			RootHash: make([]byte, 32),
			Hashes:   [][]byte{make([]byte, 32)},
			Checkpoint: &protobuf.Checkpoint{
				Envelope: "mock-checkpoint-envelope",
			},
		},
		IntegratedTime: 1234567890,
	}, nil
}

// GetLogID returns the mock log ID.
func (m *mockRekorClient) GetLogID() []byte {
	return m.logID
}
