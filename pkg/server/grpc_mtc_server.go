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

package server

import (
	"context"
	"crypto"
	"errors"

	"google.golang.org/grpc/codes"

	"github.com/sigstore/fulcio/pkg/config"
	fulciogrpc "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/fulcio/pkg/rhbatching"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// GRPCRhMtcCAServer is the interface for the RH MTC CA gRPC service.
type GRPCRhMtcCAServer interface {
	fulciogrpc.RhMtcCAServer
}

type grpcRhMtcCAServer struct {
	fulciogrpc.UnimplementedRhMtcCAServer
	batchManager      *rhbatching.BatchManager
	algorithmRegistry *signature.AlgorithmRegistryConfig
	identity.IssuerPool
}

// NewGRPCRhMtcCAServer creates a new RH MTC CA gRPC server.
func NewGRPCRhMtcCAServer(batchManager *rhbatching.BatchManager, algorithmRegistry *signature.AlgorithmRegistryConfig, ip identity.IssuerPool) GRPCRhMtcCAServer {
	return &grpcRhMtcCAServer{
		batchManager:      batchManager,
		algorithmRegistry: algorithmRegistry,
		IssuerPool:        ip,
	}
}

// CreateMTCCertificate handles the MTC certificate issuance flow: authenticates
// the caller, submits the request to the batch queue, and returns the MTC
// certificate once the batch has been processed and logged.
func (g *grpcRhMtcCAServer) CreateMTCCertificate(ctx context.Context, req *fulciogrpc.CreateSigningCertificateRequest) (*fulciogrpc.RhMtcCertificate, error) {
	if g.batchManager == nil {
		return nil, handleFulcioGRPCError(ctx, codes.Unimplemented, errors.New("MTC batching not configured"), "MTC certificate issuance is not enabled on this instance")
	}

	principal, publicKey, err := validateCertificateRequest(ctx, req, g.IssuerPool, g.algorithmRegistry)
	if err != nil {
		return nil, err
	}

	return g.submitMTCRequest(ctx, principal, publicKey)
}

func (g *grpcRhMtcCAServer) submitMTCRequest(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*fulciogrpc.RhMtcCertificate, error) {
	logger := log.ContextLogger(ctx)

	responseChan := make(chan *rhbatching.BatchResponse, 1)
	if err := g.batchManager.Submit(&rhbatching.BatchRequest{
		Principal:    principal,
		PublicKey:    publicKey,
		ResponseChan: responseChan,
	}); err != nil {
		if errors.Is(err, rhbatching.ErrQueueFull) {
			return nil, handleFulcioGRPCError(ctx, codes.ResourceExhausted, err, "certificate request queue is full, please retry")
		}
		if errors.Is(err, rhbatching.ErrManagerClosed) {
			return nil, handleFulcioGRPCError(ctx, codes.Unavailable, err, "certificate service is shutting down")
		}
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, "failed to submit certificate request")
	}

	logger.Info("MTC certificate request submitted to batch queue, waiting for batch to complete...")

	select {
	case resp := <-responseChan:
		if resp.Error != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, resp.Error, "batch processing failed")
		}
		return resp.Certificate, nil
	case <-ctx.Done():
		return nil, handleFulcioGRPCError(ctx, codes.DeadlineExceeded, ctx.Err(), "request cancelled or timed out while waiting for batch")
	}
}

// GetSigningKeys returns the MTC subtree signing public keys for this instance.
func (g *grpcRhMtcCAServer) GetSigningKeys(ctx context.Context, _ *fulciogrpc.GetRhMtcPublicKeysRequest) (*fulciogrpc.RhMtcPublicKeys, error) {
	cfg := config.FromContext(ctx)
	if cfg == nil {
		err := errors.New("configuration not loaded")
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, loadingFulcioConfigurationError)
	}

	signers, err := rhbatching.LoadSubtreeSigners(cfg)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, "failed to load MTC signers")
	}

	if len(signers) == 0 {
		return &fulciogrpc.RhMtcPublicKeys{
			PublicKeys: []*fulciogrpc.RhMtcPublicKey{},
		}, nil
	}

	var publicKeys []*fulciogrpc.RhMtcPublicKey
	for _, signer := range signers {
		pubKey, err := signer.PublicKey()
		if err != nil {
			log.ContextLogger(ctx).Warnf("failed to get public key from signer: %v", err)
			continue
		}
		if pubKey == nil {
			continue
		}

		pubKeyPEM, err := cryptoutils.MarshalPublicKeyToPEM(pubKey)
		if err != nil {
			log.ContextLogger(ctx).Warnf("failed to marshal MTC public key to PEM: %v", err)
			continue
		}

		algDetails, err := signature.GetDefaultAlgorithmDetails(pubKey)
		if err != nil {
			log.ContextLogger(ctx).Warnf("failed to get algorithm details for public key: %v", err)
			continue
		}

		publicKeys = append(publicKeys, &fulciogrpc.RhMtcPublicKey{
			PublicKeyPem: string(pubKeyPEM),
			Algorithm:    algDetails.GetSignatureAlgorithm().String(),
			KeyHint:      signer.CosignerKey().HintString(),
		})
	}

	return &fulciogrpc.RhMtcPublicKeys{
		PublicKeys: publicKeys,
	}, nil
}
