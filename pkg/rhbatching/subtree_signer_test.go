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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type subtreeSignerAlgorithmTestData struct {
	name          string
	keyGen        func() (crypto.PrivateKey, error)
	wantAlgorithm string
}

func testSubtreeSignerAlgorithmDetection(t *testing.T, tests []subtreeSignerAlgorithmTestData) {
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.keyGen()
			require.NoError(t, err)

			signer, ok := key.(crypto.Signer)
			require.True(t, ok, "Generated key must implement crypto.Signer")

			impl, err := NewSubtreeSigner(signer)
			require.NoError(t, err)
			require.NotNil(t, impl)

			assert.Equal(t, tt.wantAlgorithm, impl.Algorithm())
			assert.NotEmpty(t, impl.CosignerKey().Hint(), "KeyHint should not be empty")
			assert.Len(t, impl.CosignerKey().Hint(), 4, "KeyHint should be 4 bytes")
		})
	}
}

func TestSubtreeSignerAlgorithmDetection(t *testing.T) {
	tests := []subtreeSignerAlgorithmTestData{
		{
			name: "ECDSA P-256",
			keyGen: func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			},
			wantAlgorithm: "PKIX_ECDSA_P256_SHA_256",
		},
		{
			name: "ECDSA P-384",
			keyGen: func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			},
			wantAlgorithm: "PKIX_ECDSA_P384_SHA_384",
		},
		{
			name: "ECDSA P-521",
			keyGen: func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			},
			wantAlgorithm: "PKIX_ECDSA_P521_SHA_512",
		},
		{
			name: "RSA 2048",
			keyGen: func() (crypto.PrivateKey, error) {
				return rsa.GenerateKey(rand.Reader, 2048)
			},
			wantAlgorithm: "PKIX_RSA_PKCS1V15_2048_SHA256",
		},
		{
			name: "RSA 3072",
			keyGen: func() (crypto.PrivateKey, error) {
				return rsa.GenerateKey(rand.Reader, 3072)
			},
			wantAlgorithm: "PKIX_RSA_PKCS1V15_3072_SHA256",
		},
		{
			name: "RSA 4096",
			keyGen: func() (crypto.PrivateKey, error) {
				return rsa.GenerateKey(rand.Reader, 4096)
			},
			wantAlgorithm: "PKIX_RSA_PKCS1V15_4096_SHA256",
		},
		{
			name: "Ed25519",
			keyGen: func() (crypto.PrivateKey, error) {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				return priv, err
			},
			wantAlgorithm: "PKIX_ED25519",
		},
	}
	testSubtreeSignerAlgorithmDetection(t, tests)
}

type subtreeSignerSignAndVerifyTestData struct {
	name     string
	keyGen   func() (crypto.Signer, error)
	verifyFn func(publicKey crypto.PublicKey, message, digest, signature []byte) bool
}

func testSubtreeSignerSignAndVerifyAllAlgorithms(t *testing.T, tests []subtreeSignerSignAndVerifyTestData) {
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

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.keyGen()
			require.NoError(t, err)

			signer, err := NewSubtreeSigner(key)
			require.NoError(t, err)

			treeSize := int64(2500)
			params := SubtreeSigningParams{
				SubtreeRoot:        subtreeRoot,
				Start:              0,
				End:                treeSize,
				LogID:              logID,
				MonitoringLogID:    monitoringLogID,
				MonitoringLogIndex: 0,
				MonitoringLeafHash: monitoringLeafHash,
			}

			signature, err := signer.SignSubtree(params)
			require.NoError(t, err)
			require.NotEmpty(t, signature)

			message, err := rhmtc.ConstructSubtreeMessage(subtreeRoot, 0, treeSize, signer.CosignerKey().ID(), logID, monitoringLogID, 0, monitoringLeafHash)
			require.NoError(t, err)

			// For ECDSA/RSA: digest = nativeHash(message). For Ed25519/raw-byte algorithms: digest = message itself.
			var digest []byte
			if signer.HashFunction() == crypto.Hash(0) {
				digest = message
			} else {
				h := signer.HashFunction().New()
				h.Write(message)
				digest = h.Sum(nil)
			}

			publicKey, err := signer.PublicKey()
			require.NoError(t, err)

			valid := tt.verifyFn(publicKey, message, digest, signature)
			assert.True(t, valid, "Signature verification should succeed for %s", tt.name)
		})
	}
}

func TestSubtreeSignerSignAndVerifyAllAlgorithms(t *testing.T) {
	tests := []subtreeSignerSignAndVerifyTestData{
		{
			name: "ECDSA P-256",
			keyGen: func() (crypto.Signer, error) {
				return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			},
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				pk := publicKey.(*ecdsa.PublicKey)
				return ecdsa.VerifyASN1(pk, digest, signature)
			},
		},
		{
			name: "ECDSA P-384",
			keyGen: func() (crypto.Signer, error) {
				return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			},
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				// P-384 uses SHA-384 as its native hash, not SHA-256.
				h := crypto.SHA384.New()
				h.Write(message)
				d := h.Sum(nil)
				pk := publicKey.(*ecdsa.PublicKey)
				return ecdsa.VerifyASN1(pk, d, signature)
			},
		},
		{
			name: "RSA 2048",
			keyGen: func() (crypto.Signer, error) {
				return rsa.GenerateKey(rand.Reader, 2048)
			},
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				pk := publicKey.(*rsa.PublicKey)
				err := rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest, signature)
				return err == nil
			},
		},
		{
			name: "Ed25519",
			keyGen: func() (crypto.Signer, error) {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				return priv, err
			},
			// Ed25519 signs the raw message directly (digest == message for hash(0) algorithms).
			verifyFn: func(publicKey crypto.PublicKey, message, digest, signature []byte) bool {
				pk := publicKey.(ed25519.PublicKey)
				return ed25519.Verify(pk, digest, signature)
			},
		},
	}
	testSubtreeSignerSignAndVerifyAllAlgorithms(t, tests)
}
