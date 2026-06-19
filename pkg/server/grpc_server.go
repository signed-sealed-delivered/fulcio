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
	return &grpcaCAServer{
		ct:                ct,
		ca:                ca,
		algorithmRegistry: algorithmRegistry,
		IssuerPool:        ip,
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
}

// validateCertificateRequest authenticates the OIDC token, verifies proof of
// possession of the private key(s), and checks the algorithm is permitted.
// Returns the authenticated principal, the primary public key, and the optional
// alternative public key.
func validateCertificateRequest(ctx context.Context, request *fulciogrpc.CreateSigningCertificateRequest,
	issuerPool identity.IssuerPool, algorithmRegistry *signature.AlgorithmRegistryConfig,
) (identity.Principal, crypto.PublicKey, crypto.PublicKey, error) {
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
	principal, err := issuerPool.Authenticate(ctx, token)
	if err != nil {
		return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidIdentityToken)
	}

	var publicKey crypto.PublicKey
	// Verify caller is in possession of their private key and extract
	// public key from request.
	if len(request.GetCertificateSigningRequest()) > 0 {
		// Option 1: Verify CSR
		// single key only; alt key not supported via CSR path
		csr, err := cryptoutils.ParseCSR(request.GetCertificateSigningRequest())
		if err != nil {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidCSR)
		}

		// Parse public key and check for weak key parameters
		publicKey = csr.PublicKey
		if err := goodkey.ValidatePubKey(publicKey); err != nil {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, insecurePublicKey)
		}

		if err := csr.CheckSignature(); err != nil {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidSignature)
		}

		hashFunc, err := getHashFuncForSignatureAlgorithm(csr.SignatureAlgorithm)
		if err != nil {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		isPermitted, err := algorithmRegistry.IsAlgorithmPermitted(publicKey, hashFunc)
		if err != nil {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		if !isPermitted {
			err = fmt.Errorf("signing algorithm not permitted: %T", publicKey)
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
	} else {
		// Option 2: Check the signature for proof of possession of the primary private key
		var (
			pubKeyContent     string
			proofOfPossession []byte
		)
		if pkr := request.GetPublicKeyRequest(); pkr != nil {
			if pkr.PublicKey != nil {
				pubKeyContent = pkr.PublicKey.Content
			}
			proofOfPossession = pkr.ProofOfPossession
		}
		var err error
		publicKey, err = parseAndVerifyPublicKey(ctx, pubKeyContent, proofOfPossession, principal.Name(ctx), algorithmRegistry, "signing")
		if err != nil {
			return nil, nil, nil, err
		}
	}

	// Extract and verify the optional alternative public key (dual-key path only)
	var altPublicKey crypto.PublicKey
	if pkr := request.GetPublicKeyRequest(); pkr != nil && pkr.AltPublicKey != nil {
		if len(pkr.AltProofOfPossession) == 0 {
			return nil, nil, nil, handleFulcioGRPCError(ctx, codes.InvalidArgument,
				errors.New("alt_proof_of_possession is required when alt_public_key is present"), invalidSignature)
		}
		var err error
		altPublicKey, err = parseAndVerifyPublicKey(ctx, pkr.AltPublicKey.Content, pkr.AltProofOfPossession, principal.Name(ctx), algorithmRegistry, "alternative key signing")
		if err != nil {
			return nil, nil, nil, err
		}
	}

	return principal, publicKey, altPublicKey, nil
}

// parseAndVerifyPublicKey parses a PEM public key, checks it is not weak, verifies proof
// of possession, and confirms the algorithm is permitted by the registry.
func parseAndVerifyPublicKey(ctx context.Context, keyContent string, proofOfPossession []byte,
	principalName string, algorithmRegistry *signature.AlgorithmRegistryConfig, label string,
) (crypto.PublicKey, error) {
	publicKey, err := challenges.ParsePublicKey(keyContent)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidPublicKey)
	}
	if err := goodkey.ValidatePubKey(publicKey); err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, insecurePublicKey)
	}
	algoDetails, err := signature.GetDefaultAlgorithmDetails(publicKey)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}
	verifier, err := signature.LoadDefaultVerifier(publicKey)
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}
	if err := challenges.CheckSignatureWithVerifier(verifier, proofOfPossession, principalName); err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, invalidSignature)
	}
	isPermitted, err := algorithmRegistry.IsAlgorithmPermitted(publicKey, algoDetails.GetHashType())
	if err != nil {
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}
	if !isPermitted {
		err = fmt.Errorf("%s algorithm not permitted: %T", label, publicKey)
		return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
	}
	return publicKey, nil
}

func (g *grpcaCAServer) CreateSigningCertificate(ctx context.Context, request *fulciogrpc.CreateSigningCertificateRequest) (*fulciogrpc.SigningCertificate, error) {
	logger := log.ContextLogger(ctx)

	principal, publicKey, altPublicKey, err := validateCertificateRequest(ctx, request, g.IssuerPool, g.algorithmRegistry)
	if err != nil {
		return nil, err
	}

	var csc *certauth.CodeSigningCertificate
	var sctBytes []byte
	result := &fulciogrpc.SigningCertificate{}
	// For CAs that do not support embedded SCTs or if the CT log is not configured
	if sctCa, ok := g.ca.(certauth.EmbeddedSCTCA); !ok || g.ct == nil {
		// currently configured CA doesn't support pre-certificate flow required to embed SCT in final certificate
		if dkCA, ok := g.ca.(certauth.DualKeyCertificateAuthority); ok && altPublicKey != nil {
			csc, err = dkCA.CreateDualKeyCertificate(ctx, principal, publicKey, altPublicKey)
		} else {
			csc, err = g.ca.CreateCertificate(ctx, principal, publicKey)
		}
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
		var precert *certauth.CodeSigningPreCertificate
		if dkSctCA, ok := sctCa.(certauth.DualKeyEmbeddedSCTCA); ok && altPublicKey != nil {
			precert, err = dkSctCA.CreateDualKeyPrecertificate(ctx, principal, publicKey, altPublicKey)
		} else {
			precert, err = sctCa.CreatePrecertificate(ctx, principal, publicKey)
		}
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

func (g *grpcaCAServer) Check(_ context.Context, _ *health.HealthCheckRequest) (*health.HealthCheckResponse, error) {
	return &health.HealthCheckResponse{Status: health.HealthCheckResponse_SERVING}, nil
}

func (g *grpcaCAServer) List(_ context.Context, _ *health.HealthListRequest) (*health.HealthListResponse, error) {
	return nil, status.Error(codes.Unimplemented, "unimplemented")
}

func (g *grpcaCAServer) Watch(_ *health.HealthCheckRequest, _ health.Health_WatchServer) error {
	return status.Error(codes.Unimplemented, "unimplemented")
}

// createDualKeyCertificate creates an ITU-T X.509 (2019) clause 9.8 dual-key certificate
// binding both the subject's primary and alternative public keys to the same identity.
func (g *grpcaCAServer) createDualKeyCertificate(ctx context.Context, principal identity.Principal, publicKey, altPublicKey crypto.PublicKey) (*fulciogrpc.SigningCertificate, error) {
	logger := log.ContextLogger(ctx)

	dkCA, ok := g.ca.(certauth.DualKeyCertificateAuthority)
	if !ok {
		err := errors.New("configured CA does not support dual-key certificate issuance")
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
	}

	csc, err := dkCA.CreateDualKeyCertificate(ctx, principal, publicKey, altPublicKey)
	if err != nil {
		if _, ok := err.(certauth.ValidationError); ok {
			return nil, handleFulcioGRPCError(ctx, codes.InvalidArgument, err, err.Error())
		}
		err = fmt.Errorf("error creating dual-key certificate: %w", err)
		return nil, handleFulcioGRPCError(ctx, codes.Internal, err, genericCAError)
	}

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
		logger.Info("Skipping CT log upload for dual-key certificate.")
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

	return result, nil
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
