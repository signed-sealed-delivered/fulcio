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
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/log"
	rhmtcv1 "github.com/sigstore/protobuf-specs/gen/pb-go/rh/mtc/v1"
	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// DefaultBatchProcessor implements the BatchProcessor interface.
type DefaultBatchProcessor struct {
	monitoringClient MonitoringLogClient
	commitmentClient CommitmentLogClient
	subtreeSigners   []SubtreeSigner
	tileByteBudget   int
}

// NewDefaultBatchProcessor creates a new batch processor.
func NewDefaultBatchProcessor(
	monitoringClient MonitoringLogClient,
	commitmentClient CommitmentLogClient,
	subtreeSigners []SubtreeSigner,
	tileByteBudget int,
) (*DefaultBatchProcessor, error) {
	if monitoringClient == nil {
		return nil, fmt.Errorf("monitoringClient is required")
	}
	if commitmentClient == nil {
		return nil, fmt.Errorf("commitmentClient is required")
	}
	if len(subtreeSigners) == 0 {
		return nil, fmt.Errorf("at least one subtreeSigner is required")
	}
	if tileByteBudget <= 0 || tileByteBudget > 65535 {
		return nil, fmt.Errorf("tileByteBudget must be between 1 and 65535, got %d", tileByteBudget)
	}
	return &DefaultBatchProcessor{
		monitoringClient: monitoringClient,
		commitmentClient: commitmentClient,
		subtreeSigners:   subtreeSigners,
		tileByteBudget:   tileByteBudget,
	}, nil
}

// ProcessBatch processes a batch of certificate requests, splitting into sub-batches
// to keep each monitoring entry within the configured TileByteBudget.
func (p *DefaultBatchProcessor) ProcessBatch(ctx context.Context, requests []*BatchRequest) error {
	if len(requests) == 0 {
		return nil
	}

	validEntries := make([]*protobuf.RhMtcTBSCertificateLogEntry, 0, len(requests))
	validIndices := make([]int, 0, len(requests))

	for i, req := range requests {
		entry, err := ca.MakeRHTBSCertificateLogEntry(ctx, req.Principal, req.PublicKey)
		if err != nil {
			p.deliverError(req, fmt.Errorf("failed to create TBS entry: %w", err))
			continue
		}
		validEntries = append(validEntries, entry)
		validIndices = append(validIndices, i)
	}

	if len(validEntries) == 0 {
		return fmt.Errorf("no valid entries to upload to Rekor")
	}

	// issuer identifies the Fulcio instance that issued this batch, derived from
	// the first configured subtree signing key.
	issuerPubKey, err := p.subtreeSigners[0].PublicKey()
	if err != nil {
		return fmt.Errorf("failed to get subtree signer public key: %w", err)
	}
	issuerKeyIdentity, err := cryptoutils.NewRHKeyIdentity(issuerPubKey)
	if err != nil {
		return fmt.Errorf("failed to derive issuer from subtree signer: %w", err)
	}
	issuer := issuerKeyIdentity.ID()

	log.Logger.Debugw("[MTC] batch issuer", "issuer", hex.EncodeToString(issuer))

	certv1Entries := make([]*rhmtcv1.TBSCertificateLogEntry, len(validEntries))
	for i, entry := range validEntries {
		entry.Issuer = issuer
		certv1Entries[i] = &rhmtcv1.TBSCertificateLogEntry{
			Subject:                   entry.Subject,
			Extensions:                ca.ConvertRHMTCExtensionsToV1(entry.Extensions),
			PubKeyHash:                entry.PubKeyHash,
			NotBefore:                 entry.NotBefore,
			NotAfter:                  entry.NotAfter,
			Issuer:                    issuer,
			SubjectPublicKeyAlgorithm: entry.SubjectPublicKeyAlgorithm,
		}
		leafHash, leafErr := rhmtc.ComputeLeafHash(certv1Entries[i])
		log.Logger.Debugw("[MTC] TBS entry",
			"index", i,
			"subject", entry.Subject,
			"pubKeyHash", hex.EncodeToString(entry.PubKeyHash),
			"issuer", hex.EncodeToString(issuer),
			"leafHashErr", leafErr,
			"leafHash", func() string {
				if leafErr != nil {
					return ""
				}
				return hex.EncodeToString(leafHash[:])
			}(),
		)
	}

	groups, err := splitIntoSubBatches(certv1Entries, p.tileByteBudget)
	if err != nil {
		return fmt.Errorf("failed to split into sub-batches: %w", err)
	}

	log.Logger.Debugw("[MTC] sub-batch split",
		"totalEntries", len(certv1Entries),
		"subBatches", len(groups),
		"tileByteBudget", p.tileByteBudget,
	)

	for _, group := range groups {
		subCertV1 := make([]*rhmtcv1.TBSCertificateLogEntry, len(group))
		subValid := make([]*protobuf.RhMtcTBSCertificateLogEntry, len(group))
		subRequests := make([]*BatchRequest, len(group))
		for j, idx := range group {
			subCertV1[j] = certv1Entries[idx]
			subValid[j] = validEntries[idx]
			subRequests[j] = requests[validIndices[idx]]
		}
		if err := p.processSubBatch(ctx, subCertV1, subValid, subRequests); err != nil {
			for _, req := range subRequests {
				p.deliverError(req, fmt.Errorf("sub-batch processing failed: %w", err))
			}
		}
	}

	return nil
}

// processSubBatch runs the full pipeline for a single sub-batch:
//  1. Build Merkle tree over TBS entries
//  2. Serialize entries and upload to monitoring log
//  3. Sign subtree with monitoring log binding
//  4. Upload one rhmtccommitment entry to the commitment log
//  5. Deliver per-entry proofs to waiting clients
func (p *DefaultBatchProcessor) processSubBatch(
	ctx context.Context,
	certv1Entries []*rhmtcv1.TBSCertificateLogEntry,
	validEntries []*protobuf.RhMtcTBSCertificateLogEntry,
	requests []*BatchRequest,
) error {
	monitoringLogIdentity := p.monitoringClient.GetLogIdentity()
	monitoringLogID := monitoringLogIdentity.ID()
	commitmentLogIdentity := p.commitmentClient.GetLogIdentity()
	commitmentLogID := commitmentLogIdentity.ID()

	// Build Merkle tree over the TBS entries.
	merkleTree, err := rhmtc.BuildMerkleTree(certv1Entries)
	if err != nil {
		return fmt.Errorf("failed to build merkle tree: %w", err)
	}
	subtreeRoot := merkleTree.Root()

	log.Logger.Debugw("[MTC] merkle tree built",
		"treeSize", len(certv1Entries),
		"subtreeRoot", hex.EncodeToString(subtreeRoot),
	)

	// Serialize all TBS entries for the monitoring log.
	monitoringData, err := serializeMonitoringEntries(certv1Entries)
	if err != nil {
		return fmt.Errorf("failed to serialize TBS entries for monitoring: %w", err)
	}

	// Upload to monitoring log FIRST — the resulting index and leaf hash are
	// included in the signed subtree message, binding signatures to this entry.
	monitoringEntry, err := p.monitoringClient.UploadMonitoringEntry(ctx, monitoringData)
	if err != nil {
		return fmt.Errorf("failed to upload to monitoring log: %w", err)
	}

	log.Logger.Debugw("[MTC] monitoring entry uploaded",
		"logIndex", monitoringEntry.LogIndex,
		"leafHash", hex.EncodeToString(monitoringEntry.LeafHash),
	)

	treeSize := int64(len(certv1Entries))
	params := SubtreeSigningParams{
		SubtreeRoot:        subtreeRoot,
		Start:              0,
		End:                treeSize,
		LogID:              commitmentLogID,
		MonitoringLogID:    monitoringLogID,
		MonitoringLogIndex: monitoringEntry.LogIndex,
		MonitoringLeafHash: monitoringEntry.LeafHash,
	}

	signerResults, err := p.signSubtreeMulti(params)
	if err != nil {
		return fmt.Errorf("failed to sign subtree with all signers: %w", err)
	}

	for i, r := range signerResults {
		log.Logger.Debugw("[MTC] subtree signature",
			"index", i,
			"algorithm", r.signature.Algorithm,
			"keyHint", r.signature.KeyHint,
			"subtreeRoot", hex.EncodeToString(r.signature.SubtreeRoot),
			"treeSize", r.signature.TreeSize,
		)
	}

	subtreeSignatures := make([]*protobuf.RhMtcSubtreeSignature, 0, len(signerResults))
	for _, result := range signerResults {
		subtreeSignatures = append(subtreeSignatures, result.signature)
	}

	// Upload one rhmtccommitment entry containing all subtree signatures.
	commitmentEntry, err := p.commitmentClient.UploadCommitment(ctx,
		commitmentLogID, monitoringLogID, monitoringEntry.LogIndex, subtreeSignatures)
	if err != nil {
		return fmt.Errorf("failed to upload commitment entry: %w", err)
	}

	log.Logger.Debugw("[MTC] commitment entry uploaded",
		"logIndex", commitmentEntry.LogIndex,
		"leafHash", hex.EncodeToString(commitmentEntry.LeafHash),
		"checkpoint", commitmentEntry.Checkpoint != "",
	)

	if commitmentEntry.Checkpoint == "" {
		return fmt.Errorf("commitment entry missing checkpoint")
	}

	for i, entry := range validEntries {
		proof, err := rhmtc.BuildMerkleProof(merkleTree, i)
		if err != nil {
			p.deliverError(requests[i], fmt.Errorf("failed to build Merkle proof: %w", err))
			continue
		}

		certProof := &protobuf.RhMtcCertificateInclusionProof{
			LeafIndex: proof.LeafIndex,
			Hashes:    proof.Hashes,
		}

		var inclusionPromise *protobuf.RhMtcInclusionPromise
		if len(commitmentEntry.SignedEntryTimestamp) > 0 {
			var additionalSETs []*protobuf.RhMtcAdditionalSignedEntryTimestamp
			for _, aset := range commitmentEntry.AdditionalSignedEntryTimestamps {
				additionalSETs = append(additionalSETs, &protobuf.RhMtcAdditionalSignedEntryTimestamp{
					LogId:                aset.LogID,
					SignedEntryTimestamp: aset.SignedEntryTimestamp,
				})
			}
			inclusionPromise = &protobuf.RhMtcInclusionPromise{
				SignedEntryTimestamp:            commitmentEntry.SignedEntryTimestamp,
				AdditionalSignedEntryTimestamps: additionalSETs,
			}
		}

		mtcCert := &protobuf.RhMtcCertificate{
			TbsCertificateLogEntry: entry,
			MtcProof: &protobuf.RhMtcProof{
				BatchProof: &protobuf.RhMtcBatchProof{
					CertificateInclusionProof: certProof,
					SubtreeSignatures:         subtreeSignatures,
				},
				LogProof: &protobuf.RhMtcLogProof{
					LogIndex:         commitmentEntry.LogIndex,
					LogId:            commitmentLogID,
					InclusionHashes:  commitmentEntry.InclusionHashes,
					RootHash:         commitmentEntry.RootHash,
					TreeSize:         commitmentEntry.TreeSize,
					Checkpoint:       &protobuf.RhMtcCheckpoint{Envelope: commitmentEntry.Checkpoint},
					LeafHash:         commitmentEntry.LeafHash,
					IntegratedTime:   commitmentEntry.IntegratedTime,
					InclusionPromise: inclusionPromise,
				},
				MonitoringRef: &protobuf.RhMtcMonitoringRef{
					LogIndex:  monitoringEntry.LogIndex,
					LogId:     monitoringLogID,
					LogOrigin: monitoringLogIdentity.Origin(),
					LeafHash:  monitoringEntry.LeafHash,
				},
			},
		}
		p.deliverSuccess(requests[i], mtcCert)
	}

	return nil
}

// serializeMonitoringEntries encodes all TBS entries into a single byte slice
// for upload to the monitoring log. Format: uint32 count || (uint32 size || entry_bytes)*
func serializeMonitoringEntries(entries []*rhmtcv1.TBSCertificateLogEntry) ([]byte, error) {
	serialized := make([][]byte, len(entries))
	totalSize := 4 // uint32 count
	for i, entry := range entries {
		b, err := rhmtc.SerializeTBSCertificateLogEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		serialized[i] = b
		totalSize += 4 + len(b)
	}

	buf := make([]byte, 0, totalSize)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(entries)))
	for _, b := range serialized {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
	}
	return buf, nil
}

// splitIntoSubBatches groups indices [0, len(entries)) such that the total
// serialized size of entries in each group stays within budget bytes.
// A single oversized entry gets its own group rather than being dropped.
func splitIntoSubBatches(entries []*rhmtcv1.TBSCertificateLogEntry, budget int) ([][]int, error) {
	var groups [][]int
	var current []int
	currentSize := 0

	for i, entry := range entries {
		sz, err := rhmtc.SerializedSize(entry)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if len(current) > 0 && currentSize+sz > budget {
			groups = append(groups, current)
			current = nil
			currentSize = 0
		}
		current = append(current, i)
		currentSize += sz
	}
	if len(current) > 0 {
		groups = append(groups, current)
	}
	return groups, nil
}

// signSubtreeMulti signs the subtree with all configured signers concurrently.
func (p *DefaultBatchProcessor) signSubtreeMulti(params SubtreeSigningParams) ([]signerResult, error) {
	if len(p.subtreeSigners) == 0 {
		return nil, fmt.Errorf("no subtree signers configured")
	}

	type indexedResult struct {
		index  int
		result signerResult
	}
	resultsChan := make(chan indexedResult, len(p.subtreeSigners))

	for i, signer := range p.subtreeSigners {
		go func() {
			algorithm := signer.Algorithm()
			sig, err := signer.SignSubtree(params)
			if err != nil {
				resultsChan <- indexedResult{index: i, result: signerResult{err: err, algorithm: algorithm}}
				return
			}
			resultsChan <- indexedResult{index: i, result: signerResult{
				signer: signer,
				signature: &protobuf.RhMtcSubtreeSignature{
					Algorithm:   algorithm,
					Signature:   sig,
					SubtreeRoot: params.SubtreeRoot,
					TreeSize:    params.End - params.Start,
					Start:       params.Start,
					End:         params.End,
					KeyHint:     signer.CosignerKey().HintString(),
				},
				algorithm: algorithm,
			}}
		}()
	}

	indexed := make([]indexedResult, 0, len(p.subtreeSigners))
	var signingErrors []error

	for range p.subtreeSigners {
		ir := <-resultsChan
		if ir.result.err != nil {
			signingErrors = append(signingErrors, fmt.Errorf("%s: %w", ir.result.algorithm, ir.result.err))
			log.Logger.Warnw("subtree signing failed for algorithm", "algorithm", ir.result.algorithm, "error", ir.result.err)
		} else {
			indexed = append(indexed, ir)
		}
	}

	if len(indexed) == 0 {
		return nil, fmt.Errorf("all %d subtree signers failed: %v", len(p.subtreeSigners), signingErrors)
	}
	if len(signingErrors) > 0 {
		log.Logger.Warnw("partial subtree signing failure",
			"successful_count", len(indexed),
			"failed_count", len(signingErrors),
			"errors", signingErrors)
	}

	results := make([]signerResult, len(indexed))
	for i, ir := range indexed {
		results[i] = ir.result
	}
	return results, nil
}

func (p *DefaultBatchProcessor) deliverSuccess(req *BatchRequest, cert *protobuf.RhMtcCertificate) {
	if req.ResponseChan != nil {
		select {
		case req.ResponseChan <- &BatchResponse{Certificate: cert}:
		default:
			log.Logger.Warnw("failed to deliver certificate to response channel",
				"subject", req.Principal.Name(context.TODO()),
				"reason", "Channel full or closed")
		}
	}
}

func (p *DefaultBatchProcessor) deliverError(req *BatchRequest, err error) {
	if req.ResponseChan != nil {
		select {
		case req.ResponseChan <- &BatchResponse{Error: err}:
		default:
			log.Logger.Warnw("failed to deliver error to response channel",
				"subject", req.Principal.Name(context.TODO()),
				"error", err,
				"reason", "Channel full or closed")
		}
	}
}
