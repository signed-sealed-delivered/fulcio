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
	"context"
	"crypto"
	"fmt"
	"os"
	"strings"

	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	sigkms "github.com/sigstore/sigstore/pkg/signature/kms"
)

// LoadSubtreeSigners loads all enabled subtree signers from the configuration.
func LoadSubtreeSigners(cfg *config.FulcioConfig) ([]SubtreeSigner, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is nil")
	}

	if len(cfg.MTCSubtreeSigners) == 0 {
		return []SubtreeSigner{}, nil
	}

	var signers []SubtreeSigner

	for i, signerCfg := range cfg.MTCSubtreeSigners {
		if !signerCfg.Enabled {
			continue
		}

		cryptoSigner, err := loadSignerFromConfig(signerCfg, i)
		if err != nil {
			return nil, fmt.Errorf("failed to load signer %d: %w", i, err)
		}

		subtreeSigner, err := NewSubtreeSigner(cryptoSigner)
		if err != nil {
			return nil, fmt.Errorf("failed to create subtree signer %d: %w", i, err)
		}

		signers = append(signers, subtreeSigner)
	}

	if len(signers) == 0 {
		return nil, fmt.Errorf("no enabled subtree signers found in configuration")
	}

	return signers, nil
}

// loadSignerFromConfig loads a crypto.Signer based on the key source configuration.
func loadSignerFromConfig(cfg config.SubtreeSignerConfig, index int) (crypto.Signer, error) {
	switch cfg.KeySource {
	case "file":
		return loadSignerFromFile(cfg.FileKeyPath, cfg.FileKeyPassword)
	case "kms":
		return loadSignerFromKMS(cfg.KMSResourceID)
	// knrc - implement support for PKCS11
	// case "pkcs11":
	// return loadSignerFromPKCS11(cfg.PKCS11Config)
	default:
		return nil, fmt.Errorf("unknown key source: %q", cfg.KeySource)
	}
}

// loadSignerFromFile loads a crypto.Signer from a PEM-encoded file.
// The file can be encrypted or unencrypted.
func loadSignerFromFile(keyPath, password string) (crypto.Signer, error) {
	if keyPath == "" {
		return nil, fmt.Errorf("file_key_path is empty")
	}

	if _, err := os.Stat(keyPath); err != nil {
		return nil, fmt.Errorf("cannot access key file %q: %w", keyPath, err)
	}

	pemBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file %q: %w", keyPath, err)
	}

	var passFunc cryptoutils.PassFunc
	if password != "" {
		passFunc = func(bool) ([]byte, error) {
			return []byte(password), nil
		}
	}
	privateKey, err := cryptoutils.UnmarshalPEMToPrivateKey(pemBytes, passFunc)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal private key from %q: %w", keyPath, err)
	}

	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("loaded key from %q does not implement crypto.Signer (type: %T)", keyPath, privateKey)
	}

	pubKey := signer.Public()
	if pubKey == nil {
		return nil, fmt.Errorf("signer from %q has nil public key", keyPath)
	}

	return signer, nil
}

// loadSignerFromKMS loads a crypto.Signer from a KMS provider using the sigstore KMS abstraction.
// knrc - still to be tested
func loadSignerFromKMS(resourceID string) (crypto.Signer, error) {
	if resourceID == "" {
		return nil, fmt.Errorf("kms_resource_id is empty")
	}

	if !strings.Contains(resourceID, "://") {
		return nil, fmt.Errorf("invalid KMS resource ID format: %q (must be a URI like gcpkms://...)", resourceID)
	}

	ctx := context.Background()

	kmsSignerVerifier, err := sigkms.Get(ctx, resourceID, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("failed to get KMS signer for %q: %w", resourceID, err)
	}

	cryptoSigner, _, err := kmsSignerVerifier.CryptoSigner(ctx, func(err error) {
		log.Logger.Warnw("KMS crypto signer error", "error", err)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get crypto.Signer from KMS: %w", err)
	}

	pubKey := cryptoSigner.Public()
	if pubKey == nil {
		return nil, fmt.Errorf("KMS signer from %q has nil public key", resourceID)
	}

	log.Logger.Infow("loaded KMS signer",
		"resource_id", resourceID,
		"key_type", fmt.Sprintf("%T", pubKey))

	return cryptoSigner, nil
}
