// Copyright 2022 The Sigstore Authors.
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
//

package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	ctclient "github.com/google/certificate-transparency-go/client"
	health "google.golang.org/grpc/health/grpc_health_v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/sigstore/fulcio/pkg/batching"
	certauth "github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/challenges"
	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/fulcio/pkg/ctl"
	fulciogrpc "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/cryptoutils/goodkey"
	"github.com/sigstore/sigstore/pkg/signature"
)

type GRPCCAServer interface {
	fulciogrpc.CAServer
	health.HealthServer
}

func NewGRPCCAServer(ct *ctclient.LogClient, ca certauth.CertificateAuthority, algorithmRegistry *signature.AlgorithmRegistryConfig, ip identity.IssuerPool) GRPCCAServer {
	return NewGRPCCAServerWithBatching(ct, ca, algorithmRegistry, ip, nil)
}

func NewGRPCCAServerWithBatching(ct *ctclient.LogClient, ca certauth.CertificateAuthority, algorithmRegistry *signature.AlgorithmRegistryConfig, ip identity.IssuerPool, batchManager *batching.BatchManager) GRPCCAServer {
	return &grpcaCAServer{
		ct:                ct,
		ca:                ca,
		algorithmRegistry: algorithmRegistry,
		IssuerPool:        ip,
		batchManager:      batchManager,
	}
}

// NewGRPCCAServerWithHybrid creates a new gRPC server with hybrid certificate support.
// The hybridCA parameter provides the alternative signing capability for hybrid certificates.
func NewGRPCCAServerWithHybrid(ct *ctclient.LogClient, hybridCA certauth.HybridCA, algorithmRegistry *signature.AlgorithmRegistryConfig, ip identity.IssuerPool) GRPCCAServer {
	return &grpcaCAServer{
		ct:                ct,
		ca:                hybridCA,
		algorithmRegistry: algorithmRegistry,
		IssuerPool:        ip,
		hybridCA:          hybridCA,
	}
}

// NewGRPCCAServerWithHybridAndBatching creates a new gRPC server with both hybrid and batching support.
func NewGRPCCAServerWithHybridAndBatching(ct *ctclient.LogClient, hybridCA certauth.HybridCA, algorithmRegistry *signature.AlgorithmRegistryConfig, ip identity.IssuerPool, batchManager *batching.BatchManager) GRPCCAServer {
	return &grpcaCAServer{
		ct:                ct,
		ca:                hybridCA,
		algorithmRegistry: algorithmRegistry,
		IssuerPool:        ip,
		batchManager:      batchManager,
		hybridCA:          hybridCA,
	}
}

const (
	MetadataOIDCTokenKey = "oidcidentitytoken"
)

type grpcaCAServer struct {
	fulciogrpc.UnimplementedCAServer
	ct                *ctclient.LogClient
	ca                certauth.CertificateAuthority
	algorithmRegistry *signature.AlgorithmRegistryConfig
	identity.IssuerPool
	batchManager *batching.BatchManager
	hybridCA     certauth.HybridCA
}

func (g *grpcaCAServer) CreateSigningCertificate(ctx context.Context, request *fulciogrpc.CreateSigningCertificateRequest) (*fulciogrpc.SigningCertificate, error) {
	logger := log.ContextLogger(ctx)

	// OIDC token either is passed in gRPC field or was extracted from HTTP headers
	token := ""
	if request.Credentials != nil {
		token = request.Credentials.GetOidcIdentityToken()
	}

	if token == "" {
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			vals := md.Get(MetadataOIDCTokenKey)
			if len(vals) == 1 {
				token = vals[0]
			}
		}
	}

	// Authenticate OIDC ID token by checking signature
	principal, err := g.Authenticate(ctx, token)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidIdentityToken)
	}

	var publicKey crypto.PublicKey
	var hashFunc crypto.Hash
	// Verify caller is in possession of their private key and extract
	// public key from request.
	if len(request.GetCertificateSigningRequest()) > 0 {
		// Option 1: Verify CSR
		csr, err := cryptoutils.ParseCSR(request.GetCertificateSigningRequest())
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidCSR)
		}

		// Parse public key and check for weak key parameters
		publicKey = csr.PublicKey
		if err := goodkey.ValidatePubKey(publicKey); err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, insecurePublicKey)
		}

		if err := csr.CheckSignature(); err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidSignature)
		}

		hashFunc, err = getHashFuncForSignatureAlgorithm(csr.SignatureAlgorithm)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
	} else {
		// Option 2: Check the signature for proof of possession of a private key
		var (
			pubKeyContent     string
			proofOfPossession []byte
			err               error
		)
		if request.GetPublicKeyRequest() != nil {
			if request.GetPublicKeyRequest().PublicKey != nil {
				pubKeyContent = request.GetPublicKeyRequest().PublicKey.Content
			}
			proofOfPossession = request.GetPublicKeyRequest().ProofOfPossession
		}

		// Parse public key and check for weak parameters
		publicKey, err = challenges.ParsePublicKey(pubKeyContent)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidPublicKey)
		}
		if err := goodkey.ValidatePubKey(publicKey); err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, insecurePublicKey)
		}

		proofOfPossessionAlgo, err := signature.GetDefaultAlgorithmDetails(publicKey)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		verifier, err := signature.LoadDefaultVerifier(publicKey)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		// TODO: Ideally this comes from the verifier
		hashFunc = proofOfPossessionAlgo.GetHashType()

		// Check proof of possession signature
		if err := challenges.CheckSignatureWithVerifier(verifier, proofOfPossession, principal.Name(ctx)); err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidSignature)
		}
	}

	// Check whether the public-key/hash algorithm combination is allowed
	isPermitted, err := g.algorithmRegistry.IsAlgorithmPermitted(publicKey, hashFunc)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}
	if !isPermitted {
		err = fmt.Errorf("signing algorithm not permitted: %T, %s", publicKey, hashFunc)
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}

	// Check for mode header (mtc or hybrid)
	var requestedMode string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		vals := md.Get("x-fulcio-mode")
		if len(vals) > 0 {
			requestedMode = vals[0]
		}
	}

	// Handle MTC mode
	if requestedMode == "mtc" && g.batchManager != nil {
		logger.Infof("Client requested MTC mode via X-Fulcio-Mode header")
		return g.createMTCCertificate(ctx, principal, publicKey)
	}

	// Handle hybrid mode
	if requestedMode == "hybrid" && g.hybridCA != nil {
		logger.Infof("Client requested hybrid mode via X-Fulcio-Mode header")
		return g.createHybridCertificate(ctx, principal, publicKey)
	}

	// Log debug info about available modes
	if g.batchManager != nil && requestedMode != "mtc" {
		logger.Debugf("BatchManager available but client did not request MTC, using traditional certificate")
	}
	if g.hybridCA != nil && requestedMode != "hybrid" {
		logger.Debugf("HybridCA available but client did not request hybrid, using traditional certificate")
	}

	var csc *certauth.CodeSigningCertificate
	var sctBytes []byte
	result := &fulciogrpc.SigningCertificate{}
	// For CAs that do not support embedded SCTs or if the CT log is not configured
	if sctCa, ok := g.ca.(certauth.EmbeddedSCTCA); !ok || g.ct == nil {
		// currently configured CA doesn't support pre-certificate flow required to embed SCT in final certificate
		csc, err = g.ca.CreateCertificate(ctx, principal, publicKey)
		if err != nil {
			// if the error was due to invalid input in the request, return HTTP 400
			if _, ok := err.(certauth.ValidationError); ok {
				return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
			}
			err = fmt.Errorf("error creating certificate: %w", err)
			// otherwise return a 500 error to reflect that it is a transient server issue that the client can't resolve
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
		}

		// Submit to CTL
		if g.ct != nil {
			sct, err := g.ct.AddChain(ctx, ctl.BuildCTChain(csc.FinalCertificate, csc.FinalChain))
			if err != nil {
				return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToEnterCertInCTL)
			}
			// convert to AddChainResponse because Cosign expects this struct.
			addChainResp, err := ctl.ToAddChainResponse(sct)
			if err != nil {
				return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalSCT)
			}
			sctBytes, err = json.Marshal(addChainResp)
			if err != nil {
				return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalSCT)
			}
		} else {
			logger.Info("Skipping CT log upload.")
		}

		finalPEM, err := csc.CertPEM()
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
		}

		finalChainPEM, err := csc.ChainPEM()
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
		}

		result.Certificate = &fulciogrpc.SigningCertificate_SignedCertificateDetachedSct{
			SignedCertificateDetachedSct: &fulciogrpc.SigningCertificateDetachedSCT{
				Chain: &fulciogrpc.CertificateChain{
					Certificates: append([]string{finalPEM}, finalChainPEM...),
				},
			},
		}
		if len(sctBytes) > 0 {
			result.GetSignedCertificateDetachedSct().SignedCertificateTimestamp = sctBytes
		}
	} else {
		precert, err := sctCa.CreatePrecertificate(ctx, principal, publicKey)
		if err != nil {
			// if the error was due to invalid input in the request, return HTTP 400
			if _, ok := err.(certauth.ValidationError); ok {
				return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
			}
			err = fmt.Errorf("error creating a pre-certificate and chain: %w", err)
			// otherwise return a 500 error to reflect that it is a transient server issue that the client can't resolve
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
		}
		// submit precertificate and chain to CT log
		sct, err := g.ct.AddPreChain(ctx, ctl.BuildCTChain(precert.PreCert, precert.CertChain))
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToEnterCertInCTL)
		}
		csc, err = sctCa.IssueFinalCertificate(ctx, precert, sct)
		if err != nil {
			err = fmt.Errorf("error issuing final certificate using the pre-certificate with CA backend: %w", err)
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
		}

		finalPEM, err := csc.CertPEM()
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
		}

		finalChainPEM, err := csc.ChainPEM()
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
		}

		result.Certificate = &fulciogrpc.SigningCertificate_SignedCertificateEmbeddedSct{
			SignedCertificateEmbeddedSct: &fulciogrpc.SigningCertificateEmbeddedSCT{
				Chain: &fulciogrpc.CertificateChain{
					Certificates: append([]string{finalPEM}, finalChainPEM...),
				},
			},
		}
	}

	metricNewEntries.Inc()

	return result, nil
}

func (g *grpcaCAServer) GetTrustBundle(ctx context.Context, _ *fulciogrpc.GetTrustBundleRequest) (*fulciogrpc.TrustBundle, error) {
	trustBundle, err := g.ca.TrustBundle(ctx)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, retrieveTrustBundleCAError)
	}

	resp := &fulciogrpc.TrustBundle{
		Chains: []*fulciogrpc.CertificateChain{},
	}

	for _, chain := range trustBundle {
		certChain := &fulciogrpc.CertificateChain{}
		for _, cert := range chain {
			certPEM, err := cryptoutils.MarshalCertificateToPEM(cert)
			if err != nil {
				return nil, handleFulcioGRPCError(ctx, codes.Internal, err, marshalingCertificateChainBundleCAError)
			}
			certChain.Certificates = append(certChain.Certificates, string(certPEM))
		}
		resp.Chains = append(resp.Chains, certChain)
	}
	return resp, nil
}

func (g *grpcaCAServer) GetConfiguration(ctx context.Context, _ *fulciogrpc.GetConfigurationRequest) (*fulciogrpc.Configuration, error) {
	cfg := config.FromContext(ctx)
	if cfg == nil {
		err := errors.New("configuration not loaded")
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, loadingFulcioConfigurationError)
	}

	return &fulciogrpc.Configuration{
		Issuers: cfg.ToIssuers(),
	}, nil
}

func (g *grpcaCAServer) GetMTCPublicKeys(ctx context.Context, _ *fulciogrpc.GetMTCPublicKeysRequest) (*fulciogrpc.MTCPublicKeys, error) {
	cfg := config.FromContext(ctx)
	if cfg == nil {
		err := errors.New("configuration not loaded")
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, loadingFulcioConfigurationError)
	}

	signers, err := batching.LoadSubtreeSigners(cfg)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, "failed to load MTC signers")
	}

	if len(signers) == 0 {
		return &fulciogrpc.MTCPublicKeys{
			PublicKeys: []*fulciogrpc.MTCPublicKey{},
		}, nil
	}

	var publicKeys []*fulciogrpc.MTCPublicKey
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

		keyHint, err := cryptoutils.ComputeKeyHint(pubKey)
		if err != nil {
			log.ContextLogger(ctx).Warnf("failed to compute key hint: %v", err)
			continue
		}

		algDetails, err := signature.GetDefaultAlgorithmDetails(pubKey)
		if err != nil {
			log.ContextLogger(ctx).Warnf("failed to get algorithm details for public key: %v", err)
			continue
		}

		algorithm := algDetails.GetSignatureAlgorithm().String()

		publicKeys = append(publicKeys, &fulciogrpc.MTCPublicKey{
			PublicKeyPem: string(pubKeyPEM),
			Algorithm:    algorithm,
			KeyHint:      keyHint,
		})
	}

	return &fulciogrpc.MTCPublicKeys{
		PublicKeys: publicKeys,
	}, nil
}

func (g *grpcaCAServer) Check(_ context.Context, _ *health.HealthCheckRequest) (*health.HealthCheckResponse, error) {
	return &health.HealthCheckResponse{Status: health.HealthCheckResponse_SERVING}, nil
}

func (g *grpcaCAServer) List(_ context.Context, _ *health.HealthListRequest) (*health.HealthListResponse, error) {
	return nil, status.Error(codes.Unimplemented, "unimplemented")
}

func (g *grpcaCAServer) Watch(_ *health.HealthCheckRequest, _ health.Health_WatchServer) error {
	return status.Error(codes.Unimplemented, "unimplemented")
}

func getHashFuncForSignatureAlgorithm(signatureAlgorithm x509.SignatureAlgorithm) (crypto.Hash, error) {
	switch signatureAlgorithm {
	case x509.ECDSAWithSHA256:
		return crypto.SHA256, nil
	case x509.ECDSAWithSHA384:
		return crypto.SHA384, nil
	case x509.ECDSAWithSHA512:
		return crypto.SHA512, nil
	case x509.SHA256WithRSA:
		return crypto.SHA256, nil
	case x509.SHA384WithRSA:
		return crypto.SHA384, nil
	case x509.SHA512WithRSA:
		return crypto.SHA512, nil
	case x509.PureEd25519:
		return crypto.Hash(0), nil
	}
	return crypto.Hash(0), fmt.Errorf("unrecognized signature algorithm: %s", signatureAlgorithm)
}

// createMTCCertificate handles MTC batching flow: submit request to batch queue,
// block until batch completes, and return MTCCertificate.
//
// knrc: This simplifies the implementation at present, however we may also want to
// consider returning an Accepted (202) response and have the client poll for results.
func (g *grpcaCAServer) createMTCCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*fulciogrpc.SigningCertificate, error) {
	logger := log.ContextLogger(ctx)

	responseChan := make(chan *batching.BatchResponse, 1)

	batchReq := &batching.BatchRequest{
		Principal:    principal,
		PublicKey:    publicKey,
		ResponseChan: responseChan,
	}

	if err := g.batchManager.Submit(batchReq); err != nil {
		if errors.Is(err, batching.ErrQueueFull) {
			return nil, handleFulcioGRPCError(ctx, codes.ResourceExhausted, err, "certificate request queue is full, please retry")
		}
		if errors.Is(err, batching.ErrManagerClosed) {
			return nil, handleFulcioGRPCError(ctx, codes.Unavailable, err, "certificate service is shutting down")
		}
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, "failed to submit certificate request")
	}

	logger.Info("Certificate request submitted to batch queue, waiting for batch to complete...")

	select {
	case resp := <-responseChan:
		if resp.Error != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, resp.Error, "batch processing failed")
		}

		logger.Debugw("received MTC certificate from batch processor",
			"has_certificate", resp.Certificate != nil,
			"has_tbs_entry", resp.Certificate != nil && resp.Certificate.TbsCertificateLogEntry != nil,
			"has_mtc_proof", resp.Certificate != nil && resp.Certificate.MtcProof != nil)

		return &fulciogrpc.SigningCertificate{
			Certificate: &fulciogrpc.SigningCertificate_MtcCertificate{
				MtcCertificate: resp.Certificate,
			},
		}, nil

	case <-ctx.Done():
		return nil, handleFulcioGRPCError(ctx, codes.DeadlineExceeded, ctx.Err(), "request cancelled or timed out while waiting for batch")
	}
}

// createHybridCertificate creates an ITU-T X.509 (2019) hybrid certificate
// with both a primary signature and an alternative signature.
func (g *grpcaCAServer) createHybridCertificate(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*fulciogrpc.SigningCertificate, error) {
	logger := log.ContextLogger(ctx)

	csc, err := g.hybridCA.CreateHybridCertificate(ctx, principal, publicKey)
	if err != nil {
		// if the error was due to invalid input in the request, return HTTP 400
		if _, ok := err.(certauth.ValidationError); ok {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		err = fmt.Errorf("error creating hybrid certificate: %w", err)
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
	}

	// Submit to CTL if configured
	var sctBytes []byte
	if g.ct != nil {
		sct, err := g.ct.AddChain(ctx, ctl.BuildCTChain(csc.FinalCertificate, csc.FinalChain))
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToEnterCertInCTL)
		}
		addChainResp, err := ctl.ToAddChainResponse(sct)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalSCT)
		}
		sctBytes, err = json.Marshal(addChainResp)
		if err != nil {
			return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalSCT)
		}
	} else {
		logger.Info("Skipping CT log upload for hybrid certificate.")
	}

	finalPEM, err := csc.CertPEM()
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
	}

	finalChainPEM, err := csc.ChainPEM()
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, failedToMarshalCert)
	}

	result := &fulciogrpc.SigningCertificate{
		Certificate: &fulciogrpc.SigningCertificate_SignedCertificateDetachedSct{
			SignedCertificateDetachedSct: &fulciogrpc.SigningCertificateDetachedSCT{
				Chain: &fulciogrpc.CertificateChain{
					Certificates: append([]string{finalPEM}, finalChainPEM...),
				},
			},
		},
	}
	if len(sctBytes) > 0 {
		result.GetSignedCertificateDetachedSct().SignedCertificateTimestamp = sctBytes
	}

	metricNewEntries.Inc()
	logger.Infof("Issued hybrid certificate with alternative signature algorithm: %s", g.hybridCA.GetAltAlgorithm())

	return result, nil
}
