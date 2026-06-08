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

	fulciogrpc "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/rhbatching"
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

func newTestSubtreeSigner() (*rhbatching.SubtreeSignerImpl, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return rhbatching.NewSubtreeSigner(privateKey)
}

// TestRhMtcCAServer_Basic tests that the batch manager is properly wired into
// the RH MTC CA server and can process requests.
func TestRhMtcCAServer_Basic(t *testing.T) {
	config := rhbatching.NewConfig().
		WithBatchInterval(50 * time.Millisecond).
		WithBatchSizeThreshold(10)

	signer, err := newTestSubtreeSigner()
	require.NoError(t, err)

	mc := rhbatching.NewMockMonitoringClient()
	cc := rhbatching.NewMockCommitmentClient()
	processor, err := rhbatching.NewDefaultBatchProcessor(
		mc, cc,
		[]rhbatching.SubtreeSigner{signer},
		config.MaxLeafBytes,
	)
	require.NoError(t, err)

	batchManager, err := rhbatching.NewBatchManager(config, processor)
	require.NoError(t, err)

	batchManager.Start()
	defer func() {
		require.NoError(t, batchManager.Stop())
	}()

	server := &grpcRhMtcCAServer{
		batchManager: batchManager,
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	principal := &mockPrincipal{name: "test@example.com"}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	cert, err := server.submitMTCRequest(ctx, principal, privateKey.Public())
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.NotNil(t, cert)

	assert.GreaterOrEqual(t, elapsed, 50*time.Millisecond, "Should wait for batch timer")
	t.Logf("Certificate issued in %v (includes ~50ms batch wait)", elapsed)

	require.NotNil(t, cert.TbsCertificateLogEntry)
	require.NotNil(t, cert.MtcProof)
	assert.Equal(t, "test@example.com", cert.TbsCertificateLogEntry.Subject)
	assert.NotEmpty(t, cert.TbsCertificateLogEntry.PubKeyHash)
	assert.NotNil(t, cert.MtcProof.GetBatchProof().GetCertificateInclusionProof())
	assert.NotEmpty(t, cert.MtcProof.GetBatchProof().GetSubtreeSignatures())
}

// TestRhMtcCAServer_ThresholdTrigger tests that multiple concurrent requests
// trigger the batch size threshold.
func TestRhMtcCAServer_ThresholdTrigger(t *testing.T) {
	config := rhbatching.NewConfig().
		WithBatchInterval(10 * time.Second).
		WithBatchSizeThreshold(3)

	signer, err := newTestSubtreeSigner()
	require.NoError(t, err)

	mc := rhbatching.NewMockMonitoringClient()
	cc := rhbatching.NewMockCommitmentClient()
	processor, err := rhbatching.NewDefaultBatchProcessor(
		mc, cc,
		[]rhbatching.SubtreeSigner{signer},
		config.MaxLeafBytes,
	)
	require.NoError(t, err)

	batchManager, err := rhbatching.NewBatchManager(config, processor)
	require.NoError(t, err)

	batchManager.Start()
	defer func() {
		require.NoError(t, batchManager.Stop())
	}()

	server := &grpcRhMtcCAServer{
		batchManager: batchManager,
	}

	type result struct {
		cert    *fulciogrpc.RhMtcCertificate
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
			cert, err := server.submitMTCRequest(ctx, principal, privateKey.Public())
			results <- result{cert: cert, err: err, elapsed: time.Since(start)}
		}()
	}

	for i := 0; i < 3; i++ {
		res := <-results
		require.NoError(t, res.err, "Request %d should succeed", i+1)
		require.NotNil(t, res.cert, "Request %d should have MTC certificate", i+1)
		assert.Less(t, res.elapsed, 1*time.Second, "Should complete faster than timer interval")
		t.Logf("Request %d completed in %v (threshold triggered)", i+1, res.elapsed)
	}
}
