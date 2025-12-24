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

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/sigstore/fulcio/pkg/batching"
	fulciogrpc "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockPrincipal struct {
	name string
}

func (m *mockPrincipal) Name(ctx context.Context) string {
	return m.name
}

func (m *mockPrincipal) Embed(ctx context.Context, cert *x509.Certificate) error {
	return nil
}

func newTestSubtreeSigner() (*batching.SubtreeSignerImpl, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return batching.NewSubtreeSigner(privateKey)
}

// TestGRPCServer_MTCBatching_Basic tests that the batch manager is properly wired
// into the gRPC server and can process requests.
func TestGRPCServer_MTCBatching_Basic(t *testing.T) {
	config := batching.NewConfig().
		WithBatchInterval(50 * time.Millisecond).
		WithBatchSizeThreshold(10)

	signer, err := newTestSubtreeSigner()
	require.NoError(t, err)

	processor, err := batching.NewDefaultBatchProcessor(
		batching.NewMockRekorClient(),
		[]batching.SubtreeSigner{signer},
	)
	require.NoError(t, err)

	batchManager, err := batching.NewBatchManager(config, processor)
	require.NoError(t, err)

	batchManager.Start()
	defer func() {
		require.NoError(t, batchManager.Stop())
	}()

	server := &grpcaCAServer{
		batchManager: batchManager,
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	principal := &mockPrincipal{name: "test@example.com"}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	resp, err := server.createMTCCertificate(ctx, principal, privateKey.Public())
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.NotNil(t, resp.GetMtcCertificate(), "Expected MTC certificate")

	assert.GreaterOrEqual(t, elapsed, 50*time.Millisecond, "Should wait for batch timer")
	t.Logf("Certificate issued in %v (includes ~50ms batch wait)", elapsed)

	mtcCert := resp.GetMtcCertificate()
	require.NotNil(t, mtcCert.TbsCertificateLogEntry)
	require.NotNil(t, mtcCert.MtcProof)

	tbs := mtcCert.TbsCertificateLogEntry
	assert.Equal(t, "test@example.com", tbs.Subject)
	assert.NotEmpty(t, tbs.PubKeyHash, "Public key hash should be present")

	proof := mtcCert.MtcProof
	assert.NotNil(t, proof.InclusionProof, "Should have inclusion proof")
	assert.NotEmpty(t, proof.SubtreeSignatures, "Should have subtree signatures")
}

// TestGRPCServer_MTCBatching_ThresholdTrigger tests that multiple concurrent
// requests trigger the batch size threshold.
func TestGRPCServer_MTCBatching_ThresholdTrigger(t *testing.T) {
	config := batching.NewConfig().
		WithBatchInterval(10 * time.Second). // Long interval to force threshold trigger
		WithBatchSizeThreshold(3)

	signer, err := newTestSubtreeSigner()
	require.NoError(t, err)

	processor, err := batching.NewDefaultBatchProcessor(
		batching.NewMockRekorClient(),
		[]batching.SubtreeSigner{signer},
	)
	require.NoError(t, err)

	batchManager, err := batching.NewBatchManager(config, processor)
	require.NoError(t, err)

	batchManager.Start()
	defer func() {
		require.NoError(t, batchManager.Stop())
	}()

	server := &grpcaCAServer{
		batchManager: batchManager,
	}

	type result struct {
		resp    *fulciogrpc.SigningCertificate
		err     error
		elapsed time.Duration
	}
	results := make(chan result, 3)

	for i := 0; i < 3; i++ {
		go func() {
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				results <- result{err: err}
				return
			}

			principal := &mockPrincipal{name: "test@example.com"}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			start := time.Now()
			resp, err := server.createMTCCertificate(ctx, principal, privateKey.Public())
			elapsed := time.Since(start)

			results <- result{resp: resp, err: err, elapsed: elapsed}
		}()
	}

	for i := 0; i < 3; i++ {
		res := <-results
		require.NoError(t, res.err, "Request %d should succeed", i+1)
		require.NotNil(t, res.resp)
		assert.NotNil(t, res.resp.GetMtcCertificate(), "Request %d should have MTC certificate", i+1)

		assert.Less(t, res.elapsed, 1*time.Second, "Should complete faster than timer interval")
		t.Logf("Request %d completed in %v (threshold triggered)", i+1, res.elapsed)
	}
}
