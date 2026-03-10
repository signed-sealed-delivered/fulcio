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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/log"
	certificatev1 "github.com/sigstore/protobuf-specs/gen/pb-go/certificate/v1"
	"github.com/sigstore/sigstore-go/pkg/mtc"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// DefaultBatchProcessor implements the BatchProcessor interface.
type DefaultBatchProcessor struct {
	// rekorClient handles transparency log operations
	rekorClient RekorClient

	// subtreeSigners signs Merkle subtree roots with multiple algorithms
	subtreeSigners []SubtreeSigner
}

// NewDefaultBatchProcessor creates a new batch processor.
func NewDefaultBatchProcessor(rekorClient RekorClient, subtreeSigners []SubtreeSigner) (*DefaultBatchProcessor, error) {
	if rekorClient == nil {
		return nil, fmt.Errorf("rekorClient is required")
	}
	if len(subtreeSigners) == 0 {
		return nil, fmt.Errorf("at least one subtreeSigner is required")
	}
	return &DefaultBatchProcessor{
		rekorClient:    rekorClient,
		subtreeSigners: subtreeSigners,
	}, nil
}

// ProcessBatch processes a batch of certificate requests.
func (p *DefaultBatchProcessor) ProcessBatch(ctx context.Context, requests []*BatchRequest) error {
	if len(requests) == 0 {
		return nil
	}

	validEntries := make([]*protobuf.TBSCertificateLogEntry, 0, len(requests))
	validIndices := make([]int, 0, len(requests))

	for i, req := range requests {
		entry, err := ca.MakeTBSCertificateLogEntry(ctx, req.Principal, req.PublicKey)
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

	certv1Entries := make([]*certificatev1.TBSCertificateLogEntry, len(validEntries))
	for i, entry := range validEntries {
		certv1Entries[i] = &certificatev1.TBSCertificateLogEntry{
			Subject:    entry.Subject,
			Extensions: convertExtensions(entry.Extensions),
			PubKeyHash: entry.PubKeyHash,
			NotBefore:  entry.NotBefore,
			NotAfter:   entry.NotAfter,
		}
	}

	merkleTree, err := mtc.BuildMerkleTree(certv1Entries)
	if err != nil {
		return fmt.Errorf("failed to build merkle tree: %w", err)
	}
	subtreeRoot := merkleTree.Root()

	logID := p.rekorClient.GetLogID()
	subtreeSignatures, err := p.signSubtreeMulti(ctx, subtreeRoot, int64(len(validEntries)), logID)
	if err != nil {
		return fmt.Errorf("failed to sign subtree with all signers: %w", err)
	}

	// Build extended data: compositeMessage || (keyHash1 || sig1) || (keyHash2 || sig2) || ...
	// This commits the hashedrekord to ALL subtree signatures
	compositeMessage, err := mtc.ConstructSubtreeMessage(subtreeRoot, int64(len(validEntries)), logID)
	if err != nil {
		return fmt.Errorf("failed to construct composite message for Rekor: %w", err)
	}

	// Build key-hash-prefixed signatures, sorted by key hash for deterministic ordering
	type keyedSig struct {
		KeyHash   [32]byte
		Signature []byte
	}
	var keyedSigs []keyedSig

	for _, signer := range p.subtreeSigners {
		signerImpl, ok := signer.(*SubtreeSignerImpl)
		if !ok {
			continue
		}

		pubKey, err := signerImpl.PublicKey()
		if err != nil {
			continue
		}

		keyDER, err := cryptoutils.MarshalPublicKeyToDER(pubKey)
		if err != nil {
			continue
		}
		keyHash := sha256.Sum256(keyDER)

		// Find the corresponding signature from subtreeSignatures by key hint
		keyHint := hex.EncodeToString(keyHash[:4])
		for _, subtreeSig := range subtreeSignatures {
			if subtreeSig.GetKeyHint() == keyHint {
				keyedSigs = append(keyedSigs, keyedSig{
					KeyHash:   keyHash,
					Signature: subtreeSig.GetSignature(),
				})
				break
			}
		}
	}

	// Sort by key hash for deterministic ordering
	sort.Slice(keyedSigs, func(i, j int) bool {
		return bytes.Compare(keyedSigs[i].KeyHash[:], keyedSigs[j].KeyHash[:]) < 0
	})

	// Build extended data
	extendedData := make([]byte, 0, len(compositeMessage)+len(keyedSigs)*(32+4096))
	extendedData = append(extendedData, compositeMessage...)
	for _, ks := range keyedSigs {
		extendedData = append(extendedData, ks.KeyHash[:]...)
		extendedData = append(extendedData, ks.Signature...)
	}

	// Use first signer (classical) for hashedrekord signature
	signerImpl, ok := p.subtreeSigners[0].(*SubtreeSignerImpl)
	if !ok {
		return fmt.Errorf("first signer must be a SubtreeSignerImpl")
	}

	signerPubKey, err := signerImpl.PublicKey()
	if err != nil {
		return fmt.Errorf("failed to get signer public key: %w", err)
	}

	hashFunc, hashAlgorithm, err := mtc.GetHashAlgorithmForPublicKey(signerPubKey)
	if err != nil {
		return fmt.Errorf("failed to derive hash algorithm: %w", err)
	}

	// Hash the extended data (commits to all subtree signatures)
	hasher := hashFunc.New()
	hasher.Write(extendedData)
	rekorDigest := hasher.Sum(nil)

	// Create a NEW signature over extendedData for the hashedrekord entry
	rekorSignature, err := signerImpl.signer.Sign(nil, rekorDigest, hashFunc)
	if err != nil {
		return fmt.Errorf("failed to sign extended data for Rekor: %w", err)
	}

	hashedrekordKeyIDBytes, err := ca.HashPublicKey(signerPubKey)
	if err != nil {
		return fmt.Errorf("failed to compute hashedrekord key ID: %w", err)
	}
	var hashedrekordKeyID [32]byte
	copy(hashedrekordKeyID[:], hashedrekordKeyIDBytes)

	pubKeyBytes, err := cryptoutils.MarshalPublicKeyToPEM(signerPubKey)
	if err != nil {
		return fmt.Errorf("failed to marshal public key to PEM: %w", err)
	}

	// Upload ONE batch entry to Rekor with hashed composite message + Rekor-specific signature
	// The returned inclusion proof contains a checkpoint that is atomically consistent with the proof.
	batchEntry, err := p.rekorClient.UploadBatch(ctx, rekorDigest, hashAlgorithm, rekorSignature, pubKeyBytes)
	if err != nil {
		return fmt.Errorf("failed to upload batch to Rekor: %w", err)
	}

	checkpoint := batchEntry.InclusionProof.Checkpoint
	if checkpoint == nil {
		return fmt.Errorf("inclusion proof missing checkpoint")
	}

	// Create MTCCertificates for all entries
	if batchEntry.IntegratedTime <= 0 {
		return fmt.Errorf("invalid IntegratedTime from batch entry: %d", batchEntry.IntegratedTime)
	}

	for i, entry := range validEntries {
		proof, err := mtc.BuildMerkleProof(merkleTree, i)
		if err != nil {
			p.deliverError(requests[validIndices[i]], fmt.Errorf("failed to build Merkle proof: %w", err))
			continue
		}

		certProof := &protobuf.CertificateInclusionProof{
			LeafIndex: proof.LeafIndex,
			Hashes:    proof.Hashes,
		}

		var inclusionPromise *protobuf.InclusionPromise
		if len(batchEntry.SignedEntryTimestamp) > 0 {
			inclusionPromise = &protobuf.InclusionPromise{
				SignedEntryTimestamp:            batchEntry.SignedEntryTimestamp,
				AdditionalSignedEntryTimestamps: batchEntry.AdditionalSignedEntryTimestamps,
			}
		}

		mtcCert := &protobuf.MTCCertificate{
			TbsCertificateLogEntry: entry,
			MtcProof: &protobuf.MTCProof{
				InclusionProof:            batchEntry.InclusionProof,
				SubtreeSignatures:         subtreeSignatures,
				Checkpoint:                checkpoint,
				LogId:                     logID,
				IntegratedTime:            batchEntry.IntegratedTime,
				CertificateInclusionProof: certProof,
				HashedrekordSignature:     rekorSignature,
				HashedrekordKeyId:         hashedrekordKeyID[:],
				InclusionPromise:          inclusionPromise,
			},
		}
		p.deliverSuccess(requests[validIndices[i]], mtcCert)
	}

	return nil
}

// signSubtreeMulti signs the subtree root with all configured signers in parallel.
// Note: we allow partial failures, but do not allow a complete failure
func (p *DefaultBatchProcessor) signSubtreeMulti(
	ctx context.Context,
	subtreeRoot []byte,
	treeSize int64,
	logID []byte,
) ([]*protobuf.SubtreeSignature, error) {
	if len(p.subtreeSigners) == 0 {
		return nil, fmt.Errorf("no subtree signers configured")
	}

	type signerResult struct {
		signature *protobuf.SubtreeSignature
		err       error
		algorithm string
	}

	resultsChan := make(chan signerResult, len(p.subtreeSigners))

	for _, signer := range p.subtreeSigners {
		go func() {
			algorithm := signer.Algorithm()

			signature, err := signer.SignSubtree(subtreeRoot, treeSize, logID)
			if err != nil {
				resultsChan <- signerResult{
					signature: nil,
					err:       err,
					algorithm: algorithm,
				}
				return
			}

			subtreeSignature := &protobuf.SubtreeSignature{
				Algorithm:   algorithm,
				Signature:   signature,
				SubtreeRoot: subtreeRoot,
				TreeSize:    treeSize,
				KeyHint:     hex.EncodeToString(signer.KeyHint()),
			}

			resultsChan <- signerResult{
				signature: subtreeSignature,
				err:       nil,
				algorithm: algorithm,
			}
		}()
	}

	var signatures []*protobuf.SubtreeSignature
	var signingErrors []error

	for i := 0; i < len(p.subtreeSigners); i++ {
		result := <-resultsChan

		if result.err != nil {
			signingErrors = append(signingErrors, fmt.Errorf("%s: %w", result.algorithm, result.err))
			log.Logger.Warnw("subtree signing failed for algorithm",
				"algorithm", result.algorithm,
				"error", result.err)
		} else {
			signatures = append(signatures, result.signature)
		}
	}

	if len(signatures) == 0 {
		return nil, fmt.Errorf("all %d subtree signers failed: %v", len(p.subtreeSigners), signingErrors)
	}

	if len(signingErrors) > 0 {
		log.Logger.Warnw("partial subtree signing failure",
			"successful_count", len(signatures),
			"failed_count", len(signingErrors),
			"errors", signingErrors)
	}

	return signatures, nil
}

// deliverSuccess delivers a successful MTCCertificate to the request's response channel.
func (p *DefaultBatchProcessor) deliverSuccess(req *BatchRequest, cert *protobuf.MTCCertificate) {
	if req.ResponseChan != nil {
		select {
		case req.ResponseChan <- &BatchResponse{
			Certificate: cert,
			Error:       nil,
		}:
		default:
			log.Logger.Warnw("failed to deliver certificate to response channel",
				"subject", req.Principal.Name(context.TODO()),
				"reason", "Channel full or closed")
		}
	}
}

// deliverError delivers an error to the request's response channel.
func (p *DefaultBatchProcessor) deliverError(req *BatchRequest, err error) {
	if req.ResponseChan != nil {
		select {
		case req.ResponseChan <- &BatchResponse{
			Certificate: nil,
			Error:       err,
		}:
		default:
			log.Logger.Warnw("failed to deliver error to response channel",
				"subject", req.Principal.Name(context.TODO()),
				"error", err,
				"reason", "Channel full or closed")
		}
	}
}

// convertExtensions converts Fulcio protobuf Extensions to certificatev1 Extensions.
func convertExtensions(extensions []*protobuf.Extension) []*certificatev1.Extension {
	if extensions == nil {
		return nil
	}
	result := make([]*certificatev1.Extension, len(extensions))
	for i, ext := range extensions {
		result[i] = &certificatev1.Extension{
			Oid:   ext.Oid,
			Value: ext.Value,
		}
	}
	return result
}
