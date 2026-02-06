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

package fileca

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/fsnotify/fsnotify"
	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/ca/baseca"
	"github.com/sigstore/sigstore/pkg/signature"
)

// hybridFileCA is a file-backed certificate authority with hybrid certificate support.
type hybridFileCA struct {
	*baseca.HybridBaseCA
	// Store paths for potential file watching
	altKeyPath string
	altKeyPass string
}

// NewHybridFileCA returns a file-backed certificate authority with hybrid certificate support.
// It expects paths to a primary certificate and key (PEM encoded), and an alternative key
// for the hybrid signature.
//
// Parameters:
//   - certPath: Path to the primary CA certificate chain (PEM)
//   - keyPath: Path to the primary CA private key (PEM)
//   - keyPass: Password for the primary key (empty string if unencrypted)
//   - altKeyPath: Path to the alternative signing key for hybrid certificates (PEM)
//   - altKeyPass: Password for the alternative key (empty string if unencrypted)
//   - altAlgorithm: Algorithm for the alternative key using registry flag format (e.g., "ml-dsa-65")
//   - watch: Whether to watch for file changes
func NewHybridFileCA(certPath, keyPath, keyPass, altKeyPath, altKeyPass, altAlgorithm string, watch bool) (ca.HybridCA, error) {
	if altAlgorithm == "" {
		return nil, errors.New("alt_algorithm is required")
	}
	if _, err := signature.ParseSignatureAlgorithmFlag(altAlgorithm); err != nil {
		return nil, fmt.Errorf("invalid alt_algorithm %q: %w", altAlgorithm, err)
	}

	signerWithChain, err := loadKeyPair(certPath, keyPath, keyPass)
	if err != nil {
		return nil, fmt.Errorf("failed to load primary key pair: %w", err)
	}

	// Load alternative signing key using the same loading mechanism
	altSigner, err := loadKey(altKeyPath, altKeyPass)
	if err != nil {
		return nil, fmt.Errorf("failed to load alternative key: %w", err)
	}

	// Create hybrid base CA
	hybridBaseCA, err := baseca.NewHybridBaseCA(signerWithChain, altSigner, altAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("failed to create hybrid CA: %w", err)
	}

	fca := &hybridFileCA{
		HybridBaseCA: hybridBaseCA,
		altKeyPath:   altKeyPath,
		altKeyPass:   altKeyPass,
	}

	if watch {
		watcher, err := fsnotify.NewWatcher()
		if err != nil {
			return nil, err
		}
		err = watcher.Add(certPath)
		if err != nil {
			return nil, err
		}
		err = watcher.Add(keyPath)
		if err != nil {
			return nil, err
		}
		err = watcher.Add(altKeyPath)
		if err != nil {
			return nil, err
		}

		go ioWatchHybrid(certPath, keyPath, keyPass, altKeyPath, altKeyPass, watcher, fca.updateHybridKeyPair)
	}

	return fca, nil
}

// updateHybridKeyPair updates both the primary and alternative key pairs.
func (fca *hybridFileCA) updateHybridKeyPair(certs []*x509.Certificate, signer crypto.Signer, altSigner crypto.Signer) {
	// Get the underlying SignerWithChain and update it
	scm := fca.SignerWithChain.(*ca.SignerCertsMutex)
	scm.Lock()
	defer scm.Unlock()

	scm.Certs = certs
	scm.Signer = signer

	// Update alternative signer
	fca.AltSigner = altSigner
	fca.AltPublicKey = altSigner.Public()
}

// ioWatchHybrid watches for file changes and reloads keys when changes are detected.
func ioWatchHybrid(certPath, keyPath, keyPass, altKeyPath, altKeyPass string, watcher *fsnotify.Watcher, updateFunc func([]*x509.Certificate, crypto.Signer, crypto.Signer)) {
	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				// Reload the key pair
				signerWithChain, err := loadKeyPair(certPath, keyPath, keyPass)
				if err != nil {
					// Log error but continue watching
					continue
				}

				// Reload alternative key
				altSigner, err := loadKey(altKeyPath, altKeyPass)
				if err != nil {
					// Log error but continue watching
					continue
				}

				certs, signer := signerWithChain.GetSignerWithChain()
				updateFunc(certs, signer, altSigner)
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return
			}
			// Log error but continue watching
		}
	}
}

// Close implements the CertificateAuthority interface.
func (fca *hybridFileCA) Close() error {
	return nil
}

// Ensure hybridFileCA implements HybridCA interface
var _ ca.HybridCA = (*hybridFileCA)(nil)

// TrustBundle returns the CA certificate chain.
func (fca *hybridFileCA) TrustBundle(_ context.Context) ([][]*x509.Certificate, error) {
	certs, _ := fca.GetSignerWithChain()
	return [][]*x509.Certificate{certs}, nil
}
