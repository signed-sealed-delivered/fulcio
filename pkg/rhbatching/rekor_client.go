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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

const (
	// DefaultRekorTimeout is the default timeout for log API calls.
	DefaultRekorTimeout = 30 * time.Second
)

// ─── Tessera monitoring client ────────────────────────────────────────────────

// tesseraMonitoringClient implements MonitoringLogClient using Tessera's tile log API.
// Tessera accepts opaque byte entries via POST /add and returns the assigned log index.
// The leaf hash is RFC 6962: SHA-256(0x00 || entry bytes), computed client-side.
type tesseraMonitoringClient struct {
	httpClient  *http.Client
	baseURL     string
	logIdentity *cryptoutils.LogIdentity
}

// NewTesseraMonitoringClient creates a monitoring client for a Tessera tile log.
func NewTesseraMonitoringClient(baseURL string) (*tesseraMonitoringClient, error) {
	return NewTesseraMonitoringClientWithTimeout(baseURL, DefaultRekorTimeout)
}

// NewTesseraMonitoringClientWithTimeout creates a Tessera monitoring client with a custom timeout.
// It fetches the signed checkpoint to extract the origin string for the log identity.
func NewTesseraMonitoringClientWithTimeout(baseURL string, timeout time.Duration) (*tesseraMonitoringClient, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("baseURL is required")
	}
	base := strings.TrimRight(baseURL, "/")
	httpClient := &http.Client{Timeout: timeout}

	// Fetch the signed checkpoint to extract the origin (first line).
	cpResp, err := httpClient.Get(base + "/checkpoint")
	if err != nil {
		return nil, fmt.Errorf("fetching Tessera checkpoint: %w", err)
	}
	defer cpResp.Body.Close()
	if cpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching Tessera checkpoint: status %d", cpResp.StatusCode)
	}
	cpBody, err := io.ReadAll(cpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading Tessera checkpoint: %w", err)
	}
	origin := string(cpBody)
	if nl := strings.Index(origin, "\n"); nl >= 0 {
		origin = origin[:nl]
	}
	if origin == "" {
		return nil, fmt.Errorf("Tessera checkpoint has empty origin")
	}

	return &tesseraMonitoringClient{
		httpClient:  httpClient,
		baseURL:     base,
		logIdentity: cryptoutils.NewLogIdentityFromOrigin(origin),
	}, nil
}

// UploadMonitoringEntry posts serialized TBS entries to Tessera and returns
// the assigned index and the RFC 6962 leaf hash.
func (t *tesseraMonitoringClient) UploadMonitoringEntry(ctx context.Context, data []byte) (*MonitoringLogEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.baseURL+"/add", bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /add: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("POST /add: status %d: %s", resp.StatusCode, respBody)
	}

	var result struct {
		Index int64 `json:"index"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parsing Tessera response: %w", err)
	}

	// RFC 6962 leaf hash: SHA-256(0x00 || entry bytes)
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	leafHash := h.Sum(nil)

	log.Logger.Debugw("[MTC] monitoring entry uploaded to Tessera",
		"logIndex", result.Index,
		"leafHash", hex.EncodeToString(leafHash),
	)

	return &MonitoringLogEntry{
		LogIndex: result.Index,
		LeafHash: leafHash,
	}, nil
}

// GetLogIdentity returns the opaque log identity for this Tessera instance.
func (t *tesseraMonitoringClient) GetLogIdentity() *cryptoutils.LogIdentity {
	return t.logIdentity
}

// ─── Rekor v1 monitoring client ──────────────────────────────────────────────

// rekorV1MonitoringClient implements MonitoringLogClient using the Rekor v1
// rhmtcmonitoring entry type via POST /rh/v1/log/monitoring.
// Use this instead of tesseraMonitoringClient when a Tessera instance is not available.
type rekorV1MonitoringClient struct {
	httpClient  *http.Client
	rekorURL    string
	logIdentity *cryptoutils.LogIdentity
}

// NewRekorV1MonitoringClient creates a monitoring client backed by a Rekor v1 instance.
func NewRekorV1MonitoringClient(rekorURL string) (*rekorV1MonitoringClient, error) {
	return NewRekorV1MonitoringClientWithTimeout(rekorURL, DefaultRekorTimeout)
}

// NewRekorV1MonitoringClientWithTimeout creates a Rekor v1 monitoring client with a custom timeout.
func NewRekorV1MonitoringClientWithTimeout(rekorURL string, timeout time.Duration) (*rekorV1MonitoringClient, error) {
	if rekorURL == "" {
		return nil, fmt.Errorf("rekorURL is required")
	}
	base := strings.TrimRight(rekorURL, "/")
	httpClient := &http.Client{Timeout: timeout}

	keysResp, err := httpClient.Get(base + "/rh/v1/keys")
	if err != nil {
		return nil, fmt.Errorf("fetching Rekor v1 keys: %w", err)
	}
	defer keysResp.Body.Close()
	if keysResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching Rekor v1 keys: status %d", keysResp.StatusCode)
	}
	var keys []signerInfo
	if err := json.NewDecoder(keysResp.Body).Decode(&keys); err != nil {
		return nil, fmt.Errorf("parsing Rekor v1 keys: %w", err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("Rekor v1 returned no signing keys")
	}

	logIDBytes, err := hex.DecodeString(keys[0].LogID)
	if err != nil {
		return nil, fmt.Errorf("decoding log ID hex: %w", err)
	}
	logIdentity, err := cryptoutils.NewLogIdentityFromID(logIDBytes, keys[0].Name)
	if err != nil {
		return nil, fmt.Errorf("creating log identity: %w", err)
	}

	return &rekorV1MonitoringClient{
		httpClient:  httpClient,
		rekorURL:    base,
		logIdentity: logIdentity,
	}, nil
}

// UploadMonitoringEntry posts serialized TBS entries to Rekor v1's
// /rh/v1/log/monitoring endpoint and returns the assigned index and leaf hash.
func (r *rekorV1MonitoringClient) UploadMonitoringEntry(ctx context.Context, data []byte) (*MonitoringLogEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.rekorURL+"/rh/v1/log/monitoring", bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /rh/v1/log/monitoring: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("POST /rh/v1/log/monitoring: status %d: %s", resp.StatusCode, respBody)
	}

	var result rhv1EntryResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parsing monitoring response: %w", err)
	}

	leafHash, err := hex.DecodeString(result.LeafHash)
	if err != nil {
		return nil, fmt.Errorf("decoding leaf hash: %w", err)
	}

	log.Logger.Debugw("[MTC] monitoring entry uploaded to Rekor v1",
		"logIndex", result.LogIndex,
		"leafHash", hex.EncodeToString(leafHash),
	)

	return &MonitoringLogEntry{
		LogIndex: result.LogIndex,
		LeafHash: leafHash,
	}, nil
}

// GetLogIdentity returns the opaque log identity for this Rekor v1 monitoring instance.
func (r *rekorV1MonitoringClient) GetLogIdentity() *cryptoutils.LogIdentity {
	return r.logIdentity
}

// ─── Rekor v1 commitment client ───────────────────────────────────────────────

// rekorV1CommitmentClient implements CommitmentLogClient using the Rekor v1
// rhmtccommitment entry type via POST /rh/v1/log/commitment.
type rekorV1CommitmentClient struct {
	httpClient  *http.Client
	rekorURL    string
	logIdentity *cryptoutils.LogIdentity
}

// NewRekorV1CommitmentClient creates a commitment client backed by a Rekor v1 instance.
func NewRekorV1CommitmentClient(rekorURL string) (*rekorV1CommitmentClient, error) {
	return NewRekorV1CommitmentClientWithTimeout(rekorURL, DefaultRekorTimeout)
}

// NewRekorV1CommitmentClientWithTimeout creates a Rekor v1 commitment client with a custom timeout.
func NewRekorV1CommitmentClientWithTimeout(rekorURL string, timeout time.Duration) (*rekorV1CommitmentClient, error) {
	if rekorURL == "" {
		return nil, fmt.Errorf("rekorURL is required")
	}
	base := strings.TrimRight(rekorURL, "/")
	httpClient := &http.Client{Timeout: timeout}

	// Fetch signing key metadata from /rh/v1/keys to derive log identity.
	keysResp, err := httpClient.Get(base + "/rh/v1/keys")
	if err != nil {
		return nil, fmt.Errorf("fetching Rekor v1 keys: %w", err)
	}
	defer keysResp.Body.Close()
	if keysResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching Rekor v1 keys: status %d", keysResp.StatusCode)
	}
	var keys []signerInfo
	if err := json.NewDecoder(keysResp.Body).Decode(&keys); err != nil {
		return nil, fmt.Errorf("parsing Rekor v1 keys: %w", err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("Rekor v1 returned no signing keys")
	}

	logIDBytes, err := hex.DecodeString(keys[0].LogID)
	if err != nil {
		return nil, fmt.Errorf("decoding log ID hex: %w", err)
	}
	logIdentity, err := cryptoutils.NewLogIdentityFromID(logIDBytes, keys[0].Name)
	if err != nil {
		return nil, fmt.Errorf("creating log identity: %w", err)
	}

	return &rekorV1CommitmentClient{
		httpClient:  httpClient,
		rekorURL:    base,
		logIdentity: logIdentity,
	}, nil
}

// signerInfo is the JSON shape returned by GET /rh/v1/keys.
type signerInfo struct {
	Name      string `json:"name"`
	PubKeyPEM string `json:"public_key_pem"`
	LogID     string `json:"log_id"` // hex-encoded SHA-256(DER)
}

// rhmtcCommitmentRequest is the JSON body for POST /rh/v1/log/commitment.
type rhmtcCommitmentRequest struct {
	LogID              []byte                      `json:"logId"`
	MonitoringLogID    []byte                      `json:"monitoringLogId"`
	MonitoringLogIndex int64                       `json:"monitoringLogIndex"`
	SubtreeSignatures  []rhmtcCommitmentSubtreeSig `json:"subtreeSignatures"`
}

// rhmtcCommitmentSubtreeSig is one subtree signature item in the commitment request.
type rhmtcCommitmentSubtreeSig struct {
	Algorithm   string `json:"algorithm"`
	End         int64  `json:"end"`
	KeyHint     string `json:"keyHint,omitempty"`
	Signature   []byte `json:"signature"`
	Start       int64  `json:"start"`
	SubtreeRoot []byte `json:"subtreeRoot"`
	TreeSize    int64  `json:"treeSize"`
}

// rhv1EntryResponse is the JSON response from Rekor v1 /rh/v1/log/commitment.
type rhv1EntryResponse struct {
	LogIndex             int64               `json:"log_index"`
	LeafHash             string              `json:"leaf_hash"`             // hex-encoded
	InclusionHashes      [][]byte            `json:"inclusion_hashes"`      // base64 per element
	RootHash             string              `json:"root_hash"`             // hex-encoded
	TreeSize             int64               `json:"tree_size"`
	Checkpoint           string              `json:"checkpoint"`
	IntegratedTime       int64               `json:"integrated_time,omitempty"`
	SignedEntryTimestamp []byte              `json:"signed_entry_timestamp"`
	AdditionalSETs       []rhv1AdditionalSET `json:"additional_signed_entry_timestamps"`
}

type rhv1AdditionalSET struct {
	LogID                string `json:"log_id"`
	SignedEntryTimestamp []byte `json:"signed_entry_timestamp"`
}

// UploadCommitment posts an rhmtccommitment entry to Rekor v1 and returns the
// commitment log proof material.
func (r *rekorV1CommitmentClient) UploadCommitment(ctx context.Context, logID, monitoringLogID []byte, monitoringLogIndex int64, sigs []*protobuf.RhMtcSubtreeSignature) (*CommitmentLogEntry, error) {
	commitmentSigs := make([]rhmtcCommitmentSubtreeSig, 0, len(sigs))
	for _, sig := range sigs {
		commitmentSigs = append(commitmentSigs, rhmtcCommitmentSubtreeSig{
			Algorithm:   sig.Algorithm,
			End:         sig.End,
			KeyHint:     sig.KeyHint,
			Signature:   sig.Signature,
			Start:       sig.Start,
			SubtreeRoot: sig.SubtreeRoot,
			TreeSize:    sig.TreeSize,
		})
	}

	reqBody, err := json.Marshal(rhmtcCommitmentRequest{
		LogID:              logID,
		MonitoringLogID:    monitoringLogID,
		MonitoringLogIndex: monitoringLogIndex,
		SubtreeSignatures:  commitmentSigs,
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling commitment request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.rekorURL+"/rh/v1/log/commitment", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /rh/v1/log/commitment: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("POST /rh/v1/log/commitment: status %d: %s", resp.StatusCode, respBody)
	}

	var result rhv1EntryResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parsing commitment response: %w", err)
	}

	leafHash, err := hex.DecodeString(result.LeafHash)
	if err != nil {
		return nil, fmt.Errorf("decoding leaf hash: %w", err)
	}

	rootHash, err := hex.DecodeString(result.RootHash)
	if err != nil {
		return nil, fmt.Errorf("decoding root hash: %w", err)
	}

	var additionalSETs []CommitmentAdditionalSET
	for _, a := range result.AdditionalSETs {
		additionalSETs = append(additionalSETs, CommitmentAdditionalSET{
			LogID:                a.LogID,
			SignedEntryTimestamp: a.SignedEntryTimestamp,
		})
	}

	log.Logger.Debugw("[MTC] commitment entry uploaded to Rekor v1",
		"logIndex", result.LogIndex,
		"leafHash", hex.EncodeToString(leafHash),
	)

	return &CommitmentLogEntry{
		LogIndex:                        result.LogIndex,
		LeafHash:                        leafHash,
		InclusionHashes:                 result.InclusionHashes,
		RootHash:                        rootHash,
		TreeSize:                        result.TreeSize,
		Checkpoint:                      result.Checkpoint,
		IntegratedTime:                  result.IntegratedTime,
		SignedEntryTimestamp:            result.SignedEntryTimestamp,
		AdditionalSignedEntryTimestamps: additionalSETs,
	}, nil
}

// GetLogIdentity returns the opaque log identity for this Rekor v1 instance.
func (r *rekorV1CommitmentClient) GetLogIdentity() *cryptoutils.LogIdentity {
	return r.logIdentity
}
