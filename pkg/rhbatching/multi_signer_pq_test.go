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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"testing"

	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadSubtreeSignersWithMLDSA65(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	keyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(priv)
	require.NoError(t, err)

	tmpFile, err := os.CreateTemp("", "test-mldsa65-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())

	_, err = tmpFile.Write(keyPEM)
	require.NoError(t, err)
	tmpFile.Close()

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: tmpFile.Name(),
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 1)

	signer := signers[0]
	assert.Equal(t, "ML_DSA_65", signer.Algorithm())
	assert.NotEmpty(t, signer.CosignerKey().Hint())
	assert.Len(t, signer.CosignerKey().Hint(), 4)

	pubKey, err := signer.PublicKey()
	require.NoError(t, err)
	require.NotNil(t, pubKey)

	_, ok := pubKey.(*pqcrypto.PQPublicKey)
	require.True(t, ok, "PublicKey should be *pqcrypto.PQPublicKey")

	testSubtreeRoot := make([]byte, 32)
	testLogID := make([]byte, 32)
	for j := range testSubtreeRoot {
		testSubtreeRoot[j] = byte(j)
		testLogID[j] = byte(j + 100)
	}
	signature, err := signer.SignSubtree(SubtreeSigningParams{
		SubtreeRoot:        testSubtreeRoot,
		Start:              0,
		End:                100,
		LogID:              testLogID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	})
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
	assert.Len(t, signature, pqcrypto.MLDSA65SignatureSize)
}

func TestLoadSubtreeSignersWithMLDSA87(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA87Algorithm)
	require.NoError(t, err)

	keyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(priv)
	require.NoError(t, err)

	tmpFile, err := os.CreateTemp("", "test-mldsa87-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())

	_, err = tmpFile.Write(keyPEM)
	require.NoError(t, err)
	tmpFile.Close()

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: tmpFile.Name(),
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 1)

	signer := signers[0]
	assert.Equal(t, "ML_DSA_87", signer.Algorithm())
	assert.NotEmpty(t, signer.CosignerKey().Hint())
	assert.Len(t, signer.CosignerKey().Hint(), 4)

	testSubtreeRoot := make([]byte, 32)
	testLogID := make([]byte, 32)
	for j := range testSubtreeRoot {
		testSubtreeRoot[j] = byte(j)
		testLogID[j] = byte(j + 100)
	}
	signature, err := signer.SignSubtree(SubtreeSigningParams{
		SubtreeRoot:        testSubtreeRoot,
		Start:              0,
		End:                100,
		LogID:              testLogID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	})
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
	assert.Len(t, signature, pqcrypto.MLDSA87SignatureSize)
}

func TestLoadSubtreeSignersMixedClassicalAndPQ(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ecdsaKeyPEM, err := cryptoutils.MarshalPrivateKeyToPEM(ecdsaKey)
	require.NoError(t, err)

	ecdsaTmpFile, err := os.CreateTemp("", "test-ecdsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(ecdsaTmpFile.Name())

	_, err = ecdsaTmpFile.Write(ecdsaKeyPEM)
	require.NoError(t, err)
	ecdsaTmpFile.Close()

	mldsaKey, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	mldsaKeyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(mldsaKey)
	require.NoError(t, err)

	mldsaTmpFile, err := os.CreateTemp("", "test-mldsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(mldsaTmpFile.Name())

	_, err = mldsaTmpFile.Write(mldsaKeyPEM)
	require.NoError(t, err)
	mldsaTmpFile.Close()

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: ecdsaTmpFile.Name(),
				Enabled:     true,
			},
			{
				KeySource:   "file",
				FileKeyPath: mldsaTmpFile.Name(),
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 2)

	ecdsaSigner := signers[0]
	assert.Equal(t, "PKIX_ECDSA_P256_SHA_256", ecdsaSigner.Algorithm())

	mldsaSigner := signers[1]
	assert.Equal(t, "ML_DSA_65", mldsaSigner.Algorithm())

	assert.NotEqual(t, ecdsaSigner.CosignerKey().Hint(), mldsaSigner.CosignerKey().Hint(),
		"ECDSA and ML-DSA signers should have different key hints")

	testSubtreeRoot := make([]byte, 32)
	testLogID := make([]byte, 32)
	for j := range testSubtreeRoot {
		testSubtreeRoot[j] = byte(j)
		testLogID[j] = byte(j + 100)
	}

	pqTestParams := SubtreeSigningParams{
		SubtreeRoot:        testSubtreeRoot,
		Start:              0,
		End:                100,
		LogID:              testLogID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	}
	ecdsaSig, err := ecdsaSigner.SignSubtree(pqTestParams)
	require.NoError(t, err)
	assert.NotEmpty(t, ecdsaSig)

	mldsaSig, err := mldsaSigner.SignSubtree(pqTestParams)
	require.NoError(t, err)
	assert.NotEmpty(t, mldsaSig)
	assert.Len(t, mldsaSig, pqcrypto.MLDSA65SignatureSize)

	assert.NotEqual(t, ecdsaSig, mldsaSig, "ECDSA and ML-DSA should produce different signatures")
}

func TestLoadSubtreeSignersMultiplePQKeys(t *testing.T) {
	mldsa65Key, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	mldsa65KeyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(mldsa65Key)
	require.NoError(t, err)

	mldsa65TmpFile, err := os.CreateTemp("", "test-mldsa65-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(mldsa65TmpFile.Name())

	_, err = mldsa65TmpFile.Write(mldsa65KeyPEM)
	require.NoError(t, err)
	mldsa65TmpFile.Close()

	mldsa87Key, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA87Algorithm)
	require.NoError(t, err)

	mldsa87KeyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(mldsa87Key)
	require.NoError(t, err)

	mldsa87TmpFile, err := os.CreateTemp("", "test-mldsa87-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(mldsa87TmpFile.Name())

	_, err = mldsa87TmpFile.Write(mldsa87KeyPEM)
	require.NoError(t, err)
	mldsa87TmpFile.Close()

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: mldsa65TmpFile.Name(),
				Enabled:     true,
			},
			{
				KeySource:   "file",
				FileKeyPath: mldsa87TmpFile.Name(),
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 2)

	mldsa65Signer := signers[0]
	assert.Equal(t, "ML_DSA_65", mldsa65Signer.Algorithm())

	mldsa87Signer := signers[1]
	assert.Equal(t, "ML_DSA_87", mldsa87Signer.Algorithm())

	assert.NotEqual(t, mldsa65Signer.CosignerKey().Hint(), mldsa87Signer.CosignerKey().Hint(),
		"ML-DSA-65 and ML-DSA-87 signers should have different key hints")

	testSubtreeRoot := make([]byte, 32)
	testLogID := make([]byte, 32)
	for j := range testSubtreeRoot {
		testSubtreeRoot[j] = byte(j)
		testLogID[j] = byte(j + 100)
	}

	pq2TestParams := SubtreeSigningParams{
		SubtreeRoot:        testSubtreeRoot,
		Start:              0,
		End:                100,
		LogID:              testLogID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	}
	mldsa65Sig, err := mldsa65Signer.SignSubtree(pq2TestParams)
	require.NoError(t, err)
	assert.Len(t, mldsa65Sig, pqcrypto.MLDSA65SignatureSize)

	mldsa87Sig, err := mldsa87Signer.SignSubtree(pq2TestParams)
	require.NoError(t, err)
	assert.Len(t, mldsa87Sig, pqcrypto.MLDSA87SignatureSize)
}

func TestLoadSignerFromFileMLDSA(t *testing.T) {
	priv, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	keyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(priv)
	require.NoError(t, err)

	tmpFile, err := os.CreateTemp("", "test-mldsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())

	_, err = tmpFile.Write(keyPEM)
	require.NoError(t, err)
	tmpFile.Close()

	signer, err := loadSignerFromFile(tmpFile.Name(), "")
	require.NoError(t, err)
	require.NotNil(t, signer)

	pubKey := signer.Public()
	require.NotNil(t, pubKey)

	pqPubKey, ok := pubKey.(*pqcrypto.PQPublicKey)
	require.True(t, ok, "Public key should be *pqcrypto.PQPublicKey")
	assert.Equal(t, pqcrypto.MLDSA65Algorithm, pqPubKey.Algorithm)
}

func TestHybridModeSigningScenario(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ecdsaKeyPEM, err := cryptoutils.MarshalPrivateKeyToPEM(ecdsaKey)
	require.NoError(t, err)

	ecdsaTmpFile, err := os.CreateTemp("", "test-ecdsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(ecdsaTmpFile.Name())

	_, err = ecdsaTmpFile.Write(ecdsaKeyPEM)
	require.NoError(t, err)
	ecdsaTmpFile.Close()

	mldsaKey, _, err := pqcrypto.GenerateMLDSAKeyPair(pqcrypto.MLDSA65Algorithm)
	require.NoError(t, err)

	mldsaKeyPEM, err := pqcrypto.MarshalMLDSAPrivateKeyToPEM(mldsaKey)
	require.NoError(t, err)

	mldsaTmpFile, err := os.CreateTemp("", "test-mldsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(mldsaTmpFile.Name())

	_, err = mldsaTmpFile.Write(mldsaKeyPEM)
	require.NoError(t, err)
	mldsaTmpFile.Close()

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: ecdsaTmpFile.Name(),
				Enabled:     true,
			},
			{
				KeySource:   "file",
				FileKeyPath: mldsaTmpFile.Name(),
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 2)

	subtreeRoot := make([]byte, 32)
	logID := make([]byte, 32)
	for j := range subtreeRoot {
		subtreeRoot[j] = byte(j)
		logID[j] = byte(j + 100)
	}
	treeSize := int64(2500)

	var signatures [][]byte
	var algorithms []string
	var keyHints [][]byte

	loopParams := SubtreeSigningParams{
		SubtreeRoot:        subtreeRoot,
		Start:              0,
		End:                treeSize,
		LogID:              logID,
		MonitoringLogID:    make([]byte, 32),
		MonitoringLogIndex: 0,
		MonitoringLeafHash: make([]byte, 32),
	}
	for _, signer := range signers {
		sig, err := signer.SignSubtree(loopParams)
		require.NoError(t, err)
		signatures = append(signatures, sig)
		algorithms = append(algorithms, signer.Algorithm())
		keyHints = append(keyHints, signer.CosignerKey().Hint())
	}

	require.Len(t, signatures, 2)
	assert.Contains(t, algorithms, "PKIX_ECDSA_P256_SHA_256")
	assert.Contains(t, algorithms, "ML_DSA_65")

	assert.NotEqual(t, keyHints[0], keyHints[1], "Key hints should be unique")

	assert.NotEqual(t, signatures[0], signatures[1], "Signatures should be different")
}
