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
	"encoding/hex"
	"fmt"
	"time"

	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	rekorclient "github.com/sigstore/rekor/pkg/client"
	"github.com/sigstore/rekor/pkg/generated/client"
	"github.com/sigstore/rekor/pkg/generated/client/entries"
	"github.com/sigstore/rekor/pkg/generated/client/pubkey"
	"github.com/sigstore/rekor/pkg/generated/models"
	hashedrekord "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

const (
	// DefaultRekorTimeout is the default timeout for Rekor API calls.
	DefaultRekorTimeout = 30 * time.Second
)

// ptr returns a pointer to the given value.
func ptr[T any](v T) *T {
	return &v
}

// rekorClient implements RekorClient using the Rekor API.
type rekorClient struct {
	client  *client.Rekor
	logID   []byte
	timeout time.Duration
}

// NewRekorClient creates a new Rekor client with default timeout.
func NewRekorClient(rekorURL string) (RekorClient, error) {
	return NewRekorClientWithTimeout(rekorURL, DefaultRekorTimeout)
}

// NewRekorClientWithTimeout creates a new Rekor client with custom timeout.
func NewRekorClientWithTimeout(rekorURL string, timeout time.Duration) (RekorClient, error) {
	client, err := rekorclient.GetRekorClient(rekorURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create Rekor client: %w", err)
	}

	pubKeyParams := pubkey.NewGetPublicKeyParams()
	pubKeyParams.SetTimeout(timeout)
	pubKeyResp, err := client.Pubkey.GetPublicKey(pubKeyParams)
	if err != nil {
		return nil, fmt.Errorf("failed to get Rekor public key: %w", err)
	}

	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(pubKeyResp.Payload))
	if err != nil {
		return nil, fmt.Errorf("failed to parse Rekor public key: %w", err)
	}

	logID, err := ca.HashPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute log ID: %w", err)
	}

	return &rekorClient{
		client:  client,
		logID:   logID,
		timeout: timeout,
	}, nil
}

// UploadBatch uploads a single hashedrekord entry representing the entire batch.
// The hashedrekord contains the hash of the composite message and signature.
func (r *rekorClient) UploadBatch(ctx context.Context, hashValue []byte, hashAlgorithm string, signature []byte, publicKey []byte) (*BatchRekorEntry, error) {
	hashHex := hex.EncodeToString(hashValue)

	var algorithmModel *string
	switch hashAlgorithm {
	case "sha256":
		algorithmModel = ptr(models.HashedrekordV001SchemaDataHashAlgorithmSha256)
	case "sha384":
		algorithmModel = ptr(models.HashedrekordV001SchemaDataHashAlgorithmSha384)
	case "sha512":
		algorithmModel = ptr(models.HashedrekordV001SchemaDataHashAlgorithmSha512)
	default:
		return nil, fmt.Errorf("unsupported hash algorithm: %s", hashAlgorithm)
	}

	entry := &hashedrekord.V001Entry{}
	entry.HashedRekordObj = models.HashedrekordV001Schema{
		Data: &models.HashedrekordV001SchemaData{
			Hash: &models.HashedrekordV001SchemaDataHash{
				Algorithm: algorithmModel,
				Value:     ptr(hashHex),
			},
		},
		Signature: &models.HashedrekordV001SchemaSignature{
			Content: signature,
			PublicKey: &models.HashedrekordV001SchemaSignaturePublicKey{
				Content: publicKey,
			},
		},
	}

	proposedEntry := &models.Hashedrekord{
		APIVersion: ptr(entry.APIVersion()),
		Spec:       entry.HashedRekordObj,
	}

	params := entries.NewCreateLogEntryParams()
	params.SetContext(ctx)
	params.SetProposedEntry(proposedEntry)
	params.SetTimeout(r.timeout)

	resp, err := r.client.Entries.CreateLogEntry(params)
	if err != nil {
		return nil, fmt.Errorf("failed to create Rekor batch entry: %w", err)
	}

	// Extract the single batch entry from the response
	// The response is a map with one entry (UUID -> entry details)
	if len(resp.Payload) != 1 {
		return nil, fmt.Errorf("expected 1 entry from Rekor, got %d", len(resp.Payload))
	}

	for uuid, entry := range resp.Payload {
		if entry.LogIndex == nil {
			return nil, fmt.Errorf("batch entry %s has no log index", uuid)
		}

		if entry.Verification == nil || entry.Verification.InclusionProof == nil {
			return nil, fmt.Errorf("batch entry %s has no inclusion proof", uuid)
		}

		inclusionProof := entry.Verification.InclusionProof

		hashes := make([][]byte, len(inclusionProof.Hashes))
		for i, hashStr := range inclusionProof.Hashes {
			hashBytes, err := hex.DecodeString(hashStr)
			if err != nil {
				return nil, fmt.Errorf("failed to decode hash %d: %w", i, err)
			}
			hashes[i] = hashBytes
		}

		rootHash, err := hex.DecodeString(*inclusionProof.RootHash)
		if err != nil {
			return nil, fmt.Errorf("failed to decode root hash: %w", err)
		}

		if inclusionProof.Checkpoint == nil {
			return nil, fmt.Errorf("inclusion proof missing checkpoint")
		}

		integratedTime := int64(0)
		if entry.IntegratedTime != nil {
			integratedTime = *entry.IntegratedTime
		}

		signedEntryTimestamp := []byte{}
		if entry.Verification != nil && entry.Verification.SignedEntryTimestamp != nil {
			signedEntryTimestamp = entry.Verification.SignedEntryTimestamp
		}

		var additionalSETs []*protobuf.AdditionalSignedEntryTimestamp
		if entry.Verification != nil {
			for _, a := range entry.Verification.AdditionalSignedEntryTimestamps {
				if a != nil && a.LogID != nil && a.SignedEntryTimestamp != nil {
					additionalSETs = append(additionalSETs, &protobuf.AdditionalSignedEntryTimestamp{
						LogId:                *a.LogID,
						SignedEntryTimestamp: []byte(*a.SignedEntryTimestamp),
					})
				}
			}
		}

		return &BatchRekorEntry{
			LogIndex: *entry.LogIndex,
			InclusionProof: &protobuf.InclusionProof{
				LogIndex: *inclusionProof.LogIndex,
				TreeSize: *inclusionProof.TreeSize,
				RootHash: rootHash,
				Hashes:   hashes,
				Checkpoint: &protobuf.Checkpoint{
					Envelope: *inclusionProof.Checkpoint,
				},
			},
			IntegratedTime:                  integratedTime,
			SignedEntryTimestamp:            signedEntryTimestamp,
			AdditionalSignedEntryTimestamps: additionalSETs,
		}, nil
	}

	// Should never reach here due to length check above
	return nil, fmt.Errorf("no entry returned from Rekor")
}

// GetLogID returns the transparency log identifier.
func (r *rekorClient) GetLogID() []byte {
	return r.logID
}
