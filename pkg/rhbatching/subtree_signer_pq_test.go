//go:build pq_circl || pq_openssl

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

package rhbatching

import (
	"crypto"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubtreeSignerAlgorithmDetectionPQ(t *testing.T) {
	tests := []subtreeSignerAlgorithmTestData{
		{
			name: "ML-DSA-65",
			keyGen: func() (crypto.PrivateKey, error) {
				priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
				return priv, err
			},
			wantAlgorithm: "ML_DSA_65",
		},
		{
			name: "ML-DSA-87",
			keyGen: func() (crypto.PrivateKey, error) {
				priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA87Algorithm)
				return priv, err
			},
			wantAlgorithm: "ML_DSA_87",
		},
	}
	testSubtreeSignerAlgorithmDetection(t, tests)
}

func TestSubtreeSignerSignAndVerifyPQ(t *testing.T) {
	tests := []subtreeSignerSignAndVerifyTestData{
		{
			name: "ML-DSA-65",
			keyGen: func() (crypto.Signer, error) {
				priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
				return priv, err
			},
			// ML-DSA signs SHA-256(message) as raw bytes; verify against digest.
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				pk, ok := publicKey.(*pqcrypto.PQPublicKey)
				if !ok {
					return false
				}
				return pk.Verify(digest, signature)
			},
		},
		{
			name: "ML-DSA-87",
			keyGen: func() (crypto.Signer, error) {
				priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA87Algorithm)
				return priv, err
			},
			// ML-DSA signs SHA-256(message) as raw bytes; verify against digest.
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				pk, ok := publicKey.(*pqcrypto.PQPublicKey)
				if !ok {
					return false
				}
				return pk.Verify(digest, signature)
			},
		},
	}
	testSubtreeSignerSignAndVerifyAllAlgorithms(t, tests)
}

func TestSubtreeSignerWithMLDSA65(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	signer, err := NewSubtreeSigner(priv)
	require.NoError(t, err)
	require.NotNil(t, signer)

	assert.Equal(t, "ML_DSA_65", signer.Algorithm())
	assert.NotEmpty(t, signer.CosignerKey().Hint())
	assert.Len(t, signer.CosignerKey().Hint(), 4)

	subtreeRoot := make([]byte, 32)
	for i := range subtreeRoot {
		subtreeRoot[i] = byte(i)
	}
	logID := make([]byte, 32)
	for i := range logID {
		logID[i] = byte(i + 100)
	}
	monitoringLogID := make([]byte, 32)
	monitoringLeafHash := make([]byte, 32)

	pqParams65 := SubtreeSigningParams{
		SubtreeRoot:        subtreeRoot,
		Start:              0,
		End:                2500,
		LogID:              logID,
		MonitoringLogID:    monitoringLogID,
		MonitoringLogIndex: 0,
		MonitoringLeafHash: monitoringLeafHash,
	}
	signature, err := signer.SignSubtree(pqParams65)
	require.NoError(t, err)
	require.NotEmpty(t, signature)
	assert.Len(t, signature, pqcrypto.MLDSA65SignatureSize)

	message, err := rhmtc.ConstructSubtreeMessage(subtreeRoot, 0, 2500, signer.CosignerKey().ID(), logID, monitoringLogID, 0, monitoringLeafHash)
	require.NoError(t, err)

	pubKey, err := signer.PublicKey()
	require.NoError(t, err)

	pqPubKey, ok := pubKey.(*pqcrypto.PQPublicKey)
	require.True(t, ok, "PublicKey should return *pqcrypto.PQPublicKey")
	assert.True(t, pqPubKey.Verify(message, signature), "Signature verification should succeed")
}

func TestSubtreeSignerWithMLDSA87(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA87Algorithm)
	require.NoError(t, err)

	signer, err := NewSubtreeSigner(priv)
	require.NoError(t, err)
	require.NotNil(t, signer)

	assert.Equal(t, "ML_DSA_87", signer.Algorithm())
	assert.NotEmpty(t, signer.CosignerKey().Hint())
	assert.Len(t, signer.CosignerKey().Hint(), 4)

	subtreeRoot := make([]byte, 32)
	for i := range subtreeRoot {
		subtreeRoot[i] = byte(i)
	}
	logID := make([]byte, 32)
	for i := range logID {
		logID[i] = byte(i + 100)
	}
	monitoringLogID := make([]byte, 32)
	monitoringLeafHash := make([]byte, 32)

	pqParams87 := SubtreeSigningParams{
		SubtreeRoot:        subtreeRoot,
		Start:              0,
		End:                2500,
		LogID:              logID,
		MonitoringLogID:    monitoringLogID,
		MonitoringLogIndex: 0,
		MonitoringLeafHash: monitoringLeafHash,
	}
	signature, err := signer.SignSubtree(pqParams87)
	require.NoError(t, err)
	require.NotEmpty(t, signature)
	assert.Len(t, signature, pqcrypto.MLDSA87SignatureSize)

	message, err := rhmtc.ConstructSubtreeMessage(subtreeRoot, 0, 2500, signer.CosignerKey().ID(), logID, monitoringLogID, 0, monitoringLeafHash)
	require.NoError(t, err)

	pubKey, err := signer.PublicKey()
	require.NoError(t, err)

	pqPubKey, ok := pubKey.(*pqcrypto.PQPublicKey)
	require.True(t, ok, "PublicKey should return *pqcrypto.PQPublicKey")
	assert.True(t, pqPubKey.Verify(message, signature), "Signature verification should succeed")
}

func TestSubtreeSignerMLDSAKeyHintUniqueness(t *testing.T) {
	priv1, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	priv2, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	signer1, err := NewSubtreeSigner(priv1)
	require.NoError(t, err)

	signer2, err := NewSubtreeSigner(priv2)
	require.NoError(t, err)

	assert.NotEqual(t, signer1.CosignerKey().HintString(), signer2.CosignerKey().HintString(),
		"Different ML-DSA keys should have different key hints")
}

func TestSubtreeSignerMLDSADeterministicSignatures(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	signer, err := NewSubtreeSigner(priv)
	require.NoError(t, err)

	subtreeRoot := make([]byte, 32)
	for i := range subtreeRoot {
		subtreeRoot[i] = byte(i)
	}
	logID := make([]byte, 32)
	for i := range logID {
		logID[i] = byte(i + 100)
	}

	detParams := SubtreeSigningParams{
		SubtreeRoot:        subtreeRoot,
		Start:              0,
		End:                2500,
		LogID:              logID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	}
	sig1, err := signer.SignSubtree(detParams)
	require.NoError(t, err)

	sig2, err := signer.SignSubtree(detParams)
	require.NoError(t, err)

	// ML-DSA is deterministic, so same input should produce same output
	assert.Equal(t, sig1, sig2, "ML-DSA signatures should be deterministic")
}
