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

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// MonitoringLogEntry is the result of uploading a monitoring entry (serialized
// TBS batch) to the monitoring log.
type MonitoringLogEntry struct {
	LogIndex int64
	LeafHash []byte // SHA-256(0x00 || entry bytes) — RFC 6962 leaf hash
}

// MonitoringLogClient submits serialized TBS batches to the monitoring log.
type MonitoringLogClient interface {
	// UploadMonitoringEntry posts the serialized TBS entries to the monitoring
	// log and returns the assigned log index and RFC 6962 leaf hash.
	UploadMonitoringEntry(ctx context.Context, data []byte) (*MonitoringLogEntry, error)

	// GetLogIdentity returns the log identity for this monitoring log instance.
	GetLogIdentity() *cryptoutils.LogIdentity
}

// CommitmentAdditionalSET carries one additional Signed Entry Timestamp.
type CommitmentAdditionalSET struct {
	LogID                string
	SignedEntryTimestamp []byte
}

// CommitmentLogEntry is the result of uploading an rhmtccommitment entry to
// the commitment log (Rekor v1).
type CommitmentLogEntry struct {
	LogIndex                        int64
	LeafHash                        []byte   // SHA-256(0x00 || canonical commitment JSON)
	InclusionHashes                 [][]byte // Merkle inclusion proof hashes
	RootHash                        []byte   // Merkle tree root hash
	TreeSize                        int64    // Log tree size at time of inclusion
	Checkpoint                      string   // signed-note checkpoint envelope
	IntegratedTime                  int64    // UNIX timestamp when entry was integrated
	SignedEntryTimestamp            []byte   // primary SET
	AdditionalSignedEntryTimestamps []CommitmentAdditionalSET
}

// CommitmentLogClient submits rhmtccommitment entries to the commitment log.
type CommitmentLogClient interface {
	// UploadCommitment posts an rhmtccommitment entry containing all subtree
	// signatures to the commitment log and returns the assigned log proof material.
	UploadCommitment(ctx context.Context, logID, monitoringLogID []byte, monitoringLogIndex int64, sigs []*protobuf.RhMtcSubtreeSignature) (*CommitmentLogEntry, error)

	// GetLogIdentity returns the log identity for this commitment log instance.
	GetLogIdentity() *cryptoutils.LogIdentity
}

// signerResult carries the outcome of a single subtree signing goroutine.
type signerResult struct {
	signer    SubtreeSigner
	signature *protobuf.RhMtcSubtreeSignature
	err       error
	algorithm string
}
