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

package rhbatching

import (
	"context"
	"crypto/sha256"
	"encoding/base64"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

const (
	mockMonitoringLogOrigin = "mock-monitoring-log - 0"
	mockCommitmentLogOrigin = "mock-commitment-log - 0"
)

// mockMonitoringClient is a mock implementation of MonitoringLogClient for testing.
type mockMonitoringClient struct {
	logIdentity *cryptoutils.LogIdentity
}

// NewMockMonitoringClient creates a mock monitoring log client for testing.
func NewMockMonitoringClient() *mockMonitoringClient {
	return &mockMonitoringClient{
		logIdentity: cryptoutils.NewLogIdentityFromOrigin(mockMonitoringLogOrigin),
	}
}

func (m *mockMonitoringClient) UploadMonitoringEntry(_ context.Context, data []byte) (*MonitoringLogEntry, error) {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	return &MonitoringLogEntry{
		LogIndex: 0,
		LeafHash: h.Sum(nil),
	}, nil
}

func (m *mockMonitoringClient) GetLogIdentity() *cryptoutils.LogIdentity {
	return m.logIdentity
}

// mockCommitmentClient is a mock implementation of CommitmentLogClient for testing.
type mockCommitmentClient struct {
	logIdentity *cryptoutils.LogIdentity
}

// NewMockCommitmentClient creates a mock commitment log client for testing.
func NewMockCommitmentClient() *mockCommitmentClient {
	return &mockCommitmentClient{
		logIdentity: cryptoutils.NewLogIdentityFromOrigin(mockCommitmentLogOrigin),
	}
}

func (m *mockCommitmentClient) UploadCommitment(_ context.Context, logID, monitoringLogID []byte, _ int64, _ []*protobuf.RhMtcSubtreeSignature) (*CommitmentLogEntry, error) {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(logID)
	h.Write(monitoringLogID)
	leafHash := h.Sum(nil)

	rootHash := make([]byte, 32)
	copy(rootHash, leafHash)

	return &CommitmentLogEntry{
		LogIndex:        1,
		LeafHash:        leafHash,
		InclusionHashes: [][]byte{make([]byte, 32)},
		RootHash:        rootHash,
		TreeSize:        2,
		Checkpoint:      mockCommitmentLogOrigin + "\n2\n" + base64.StdEncoding.EncodeToString(rootHash) + "\n\n— mock-key aaaa==\n",
	}, nil
}

func (m *mockCommitmentClient) GetLogIdentity() *cryptoutils.LogIdentity {
	return m.logIdentity
}
