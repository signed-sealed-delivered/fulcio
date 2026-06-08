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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadSubtreeSigners(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyPEM, err := cryptoutils.MarshalPrivateKeyToPEM(ecdsaKey)
	require.NoError(t, err)

	tmpFile, err := os.CreateTemp("", "test-ecdsa-key-*.pem")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())

	_, err = tmpFile.Write(keyPEM)
	require.NoError(t, err)
	tmpFile.Close()

	tests := []struct {
		name      string
		config    *config.FulcioConfig
		wantCount int
		wantError bool
		errorMsg  string
	}{
		{
			name:      "nil config - error",
			config:    nil,
			wantError: true,
			errorMsg:  "config is nil",
		},
		{
			name: "no signers configured - empty slice",
			config: &config.FulcioConfig{
				MTCSubtreeSigners: []config.SubtreeSignerConfig{},
			},
			wantCount: 0,
			wantError: false,
		},
		{
			name: "single enabled file-based signer - success",
			config: &config.FulcioConfig{
				MTCSubtreeSigners: []config.SubtreeSignerConfig{
					{
						KeySource:   "file",
						FileKeyPath: tmpFile.Name(),
						Enabled:     true,
					},
				},
			},
			wantCount: 1,
			wantError: false,
		},
		{
			name: "single disabled signer - error (no enabled signers)",
			config: &config.FulcioConfig{
				MTCSubtreeSigners: []config.SubtreeSignerConfig{
					{
						KeySource:   "file",
						FileKeyPath: tmpFile.Name(),
						Enabled:     false,
					},
				},
			},
			wantCount: 0,
			wantError: true,
			errorMsg:  "no enabled subtree signers found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signers, err := LoadSubtreeSigners(tt.config)

			if tt.wantError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				assert.Len(t, signers, tt.wantCount)

				for i, signer := range signers {
					assert.NotEmpty(t, signer.Algorithm(), "Signer %d algorithm should not be empty", i)
					assert.NotEmpty(t, signer.CosignerKey().ID()[:4], "Signer %d key hint should not be empty", i)

					pubKey, err := signer.PublicKey()
					require.NoError(t, err, "Signer %d should return public key", i)
					assert.NotNil(t, pubKey)

					testSubtreeRoot := make([]byte, 32)
					testLogID := make([]byte, 32)
					for j := range testSubtreeRoot {
						testSubtreeRoot[j] = byte(j)
						testLogID[j] = byte(j + 100)
					}
					testMonitoringLogID := make([]byte, 32)
					testMonitoringLeafHash := make([]byte, 32)
					signature, err := signer.SignSubtree(SubtreeSigningParams{
						SubtreeRoot:        testSubtreeRoot,
						Start:              0,
						End:                100,
						LogID:              testLogID,
						MonitoringLogID:    testMonitoringLogID,
						MonitoringLogIndex: 0,
						MonitoringLeafHash: testMonitoringLeafHash,
					})
					require.NoError(t, err, "Signer %d should be able to sign", i)
					assert.NotEmpty(t, signature)
				}
			}
		})
	}
}

func TestLoadSubtreeSigners_MultipleSigners(t *testing.T) {
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	key1Path := saveKey(t, key1, "")
	key2Path := saveKey(t, key2, "")
	defer os.Remove(key1Path)
	defer os.Remove(key2Path)

	cfg := &config.FulcioConfig{
		MTCSubtreeSigners: []config.SubtreeSignerConfig{
			{
				KeySource:   "file",
				FileKeyPath: key1Path,
				Enabled:     true,
			},
			{
				KeySource:   "file",
				FileKeyPath: key2Path,
				Enabled:     true,
			},
		},
	}

	signers, err := LoadSubtreeSigners(cfg)
	require.NoError(t, err)
	require.Len(t, signers, 2)

	assert.NotEqual(t, signers[0].CosignerKey().HintString(), signers[1].CosignerKey().HintString(), "Different keys should have different hints")

	testSubtreeRoot := make([]byte, 32)
	testLogID := make([]byte, 32)
	for j := range testSubtreeRoot {
		testSubtreeRoot[j] = byte(j)
		testLogID[j] = byte(j + 100)
	}

	testMonitoringLogID := make([]byte, 32)
	testMonitoringLeafHash := make([]byte, 32)
	params := SubtreeSigningParams{
		SubtreeRoot:        testSubtreeRoot,
		Start:              0,
		End:                100,
		LogID:              testLogID,
		MonitoringLogID:    testMonitoringLogID,
		MonitoringLogIndex: 0,
		MonitoringLeafHash: testMonitoringLeafHash,
	}

	sig1, err := signers[0].SignSubtree(params)
	require.NoError(t, err)
	assert.NotEmpty(t, sig1)

	sig2, err := signers[1].SignSubtree(params)
	require.NoError(t, err)
	assert.NotEmpty(t, sig2)

	assert.NotEqual(t, sig1, sig2, "Different keys should produce different signatures")
}

func TestLoadSignerFromFile(t *testing.T) {
	// Generate unencrypted key
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpFile := saveKey(t, ecdsaKey, "")
	defer os.Remove(tmpFile)

	// Generate password-encrypted key
	encryptedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testPassword := "test-password-123"
	tmpEncryptedFile := saveKey(t, encryptedKey, testPassword)
	defer os.Remove(tmpEncryptedFile)

	tests := []struct {
		name      string
		keyPath   string
		password  string
		wantError bool
		errorMsg  string
	}{
		{
			name:      "valid unencrypted key file - success",
			keyPath:   tmpFile,
			password:  "",
			wantError: false,
		},
		{
			name:      "valid encrypted key file with password - success",
			keyPath:   tmpEncryptedFile,
			password:  testPassword,
			wantError: false,
		},
		{
			name:      "encrypted key file without password - error",
			keyPath:   tmpEncryptedFile,
			password:  "",
			wantError: true,
			errorMsg:  "failed to unmarshal private key",
		},
		{
			name:      "encrypted key file with wrong password - error",
			keyPath:   tmpEncryptedFile,
			password:  "wrong-password",
			wantError: true,
			errorMsg:  "decrypt",
		},
		{
			name:      "empty path - error",
			keyPath:   "",
			password:  "",
			wantError: true,
			errorMsg:  "file_key_path is empty",
		},
		{
			name:      "nonexistent file - error",
			keyPath:   "/nonexistent/path/key.pem",
			password:  "",
			wantError: true,
			errorMsg:  "cannot access key file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, err := loadSignerFromFile(tt.keyPath, tt.password)

			if tt.wantError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, signer)
				assert.NotNil(t, signer.Public())
			}
		})
	}
}

func saveKey(t *testing.T, key *ecdsa.PrivateKey, password string) string {
	var keyPEM []byte
	if password == "" {
		var err error
		keyPEM, err = cryptoutils.MarshalPrivateKeyToPEM(key)
		require.NoError(t, err)
	} else {
		passFunc := func(bool) ([]byte, error) {
			return []byte(password), nil
		}
		encryptedDER, err := cryptoutils.MarshalPrivateKeyToEncryptedDER(key, passFunc)
		require.NoError(t, err)

		keyPEM = cryptoutils.PEMEncode(cryptoutils.EncryptedSigstorePrivateKeyPEMType, encryptedDER)
	}

	tmpFile, err := os.CreateTemp("", "test-key-*.pem")
	require.NoError(t, err)

	_, err = tmpFile.Write(keyPEM)
	require.NoError(t, err)
	tmpFile.Close()

	return tmpFile.Name()
}
