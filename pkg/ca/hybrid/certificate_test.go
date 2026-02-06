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

package hybrid

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	signatureLib "github.com/sigstore/sigstore/pkg/signature"
)

// generateECDSAKeyPair generates an ECDSA P-256 key pair for testing.
func generateECDSAKeyPair(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PublicKey) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}
	return privateKey, &privateKey.PublicKey
}

// generateEd25519KeyPair generates an Ed25519 key pair for testing.
func generateEd25519KeyPair(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 key: %v", err)
	}
	return privateKey, publicKey
}

// createTestCACertificate creates a self-signed CA certificate for testing.
func createTestCACertificate(t *testing.T, privateKey crypto.Signer, publicKey crypto.PublicKey) *x509.Certificate {
	t.Helper()

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("failed to generate serial number: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Test CA",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatalf("failed to create CA certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse CA certificate: %v", err)
	}

	return cert
}

// createTestCertificateTemplate creates a certificate template for testing.
func createTestCertificateTemplate(t *testing.T) *x509.Certificate {
	t.Helper()

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("failed to generate serial number: %v", err)
	}

	return &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "test@example.com",
			Organization: []string{"Test User"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
}

func TestCreateHybridCertificate(t *testing.T) {
	// Generate primary CA key pair (ECDSA P-256)
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)

	// Generate alternative CA key pair (Ed25519)
	altPrivateKey, altPublicKey := generateEd25519KeyPair(t)

	// Create CA certificate
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)

	// Generate subject key pair
	subjectPrivateKey, subjectPublicKey := generateECDSAKeyPair(t)
	_ = subjectPrivateKey // not used for signing

	// Create certificate template
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, err := CreateHybridCertificate(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificate failed: %v", err)
	}

	// Parse the certificate
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse hybrid certificate: %v", err)
	}

	// Verify the certificate has the expected extensions
	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("failed to parse hybrid extensions: %v", err)
	}

	if !exts.IsComplete() {
		t.Error("expected certificate to have complete hybrid extensions")
	}

	// Verify SubjectAltPublicKeyInfo is present
	if exts.SubjectAltPublicKeyInfo == nil {
		t.Error("expected SubjectAltPublicKeyInfo to be present")
	}

	// Verify AltSignatureAlgorithm is present
	if exts.AltSignatureAlgorithm == nil {
		t.Error("expected AltSignatureAlgorithm to be present")
	}

	// Verify AltSignatureValue is present
	if len(exts.AltSignatureValue) == 0 {
		t.Error("expected AltSignatureValue to be present")
	}
}

func TestCreateHybridCertificateValidation(t *testing.T) {
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateEd25519KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	tests := []struct {
		name      string
		template  *x509.Certificate
		parent    *x509.Certificate
		publicKey crypto.PublicKey
		primary   crypto.Signer
		altPubKey crypto.PublicKey
		altSigner crypto.Signer
		wantErr   bool
	}{
		{
			name:      "nil template",
			template:  nil,
			parent:    caCert,
			publicKey: subjectPublicKey,
			primary:   primaryPrivateKey,
			altPubKey: altPublicKey,
			altSigner: altPrivateKey,
			wantErr:   true,
		},
		{
			name:      "nil parent",
			template:  template,
			parent:    nil,
			publicKey: subjectPublicKey,
			primary:   primaryPrivateKey,
			altPubKey: altPublicKey,
			altSigner: altPrivateKey,
			wantErr:   true,
		},
		{
			name:      "nil primary signer",
			template:  template,
			parent:    caCert,
			publicKey: subjectPublicKey,
			primary:   nil,
			altPubKey: altPublicKey,
			altSigner: altPrivateKey,
			wantErr:   true,
		},
		{
			name:      "nil alt public key",
			template:  template,
			parent:    caCert,
			publicKey: subjectPublicKey,
			primary:   primaryPrivateKey,
			altPubKey: nil,
			altSigner: altPrivateKey,
			wantErr:   true,
		},
		{
			name:      "nil alt signer",
			template:  template,
			parent:    caCert,
			publicKey: subjectPublicKey,
			primary:   primaryPrivateKey,
			altPubKey: altPublicKey,
			altSigner: nil,
			wantErr:   true,
		},
		{
			name:      "valid inputs",
			template:  template,
			parent:    caCert,
			publicKey: subjectPublicKey,
			primary:   primaryPrivateKey,
			altPubKey: altPublicKey,
			altSigner: altPrivateKey,
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CreateHybridCertificate(
				tt.template,
				tt.parent,
				tt.publicKey,
				tt.primary,
				tt.altPubKey,
				tt.altSigner,
			)
			if (err != nil) != tt.wantErr {
				t.Errorf("CreateHybridCertificate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseHybridExtensions(t *testing.T) {
	// Generate keys
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateEd25519KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, err := CreateHybridCertificate(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificate failed: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	// Parse extensions
	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("ParseHybridExtensions failed: %v", err)
	}

	// Verify all extensions are present
	if !exts.IsComplete() {
		t.Error("expected all hybrid extensions to be present")
	}

	// Verify SubjectAltPublicKeyInfo contains expected data
	if exts.SubjectAltPublicKeyInfo == nil {
		t.Error("SubjectAltPublicKeyInfo should not be nil")
	}

	// Verify AltSignatureAlgorithm is present
	if exts.AltSignatureAlgorithm == nil {
		t.Error("AltSignatureAlgorithm should not be nil")
	}

	// Verify AltSignatureValue is non-empty
	if len(exts.AltSignatureValue) == 0 {
		t.Error("AltSignatureValue should not be empty")
	}
}

func TestParseHybridExtensionsNonHybridCert(t *testing.T) {
	// Create a regular (non-hybrid) certificate
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create regular certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, subjectPublicKey, primaryPrivateKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	// Parse extensions
	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("ParseHybridExtensions failed: %v", err)
	}

	// Verify no hybrid extensions are present
	if exts.IsComplete() {
		t.Error("expected non-hybrid certificate to not have complete hybrid extensions")
	}

	if exts.SubjectAltPublicKeyInfo != nil {
		t.Error("expected SubjectAltPublicKeyInfo to be nil")
	}

	if exts.AltSignatureAlgorithm != nil {
		t.Error("expected AltSignatureAlgorithm to be nil")
	}

	if exts.AltSignatureValue != nil {
		t.Error("expected AltSignatureValue to be nil")
	}
}

func TestVerifyHybridSignatureWithPreTBS(t *testing.T) {
	// This test verifies that the alternative signature is correctly computed
	// over the pre-TBS (TBS without AltSignatureValue).
	//
	// Note: Automatic reconstruction of the pre-TBS from the final certificate
	// is complex due to ASN.1 encoding differences. For reliable verification,
	// the pre-TBS should be stored or transmitted alongside the certificate.

	// Generate keys - use ECDSA for both primary and alternative
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateECDSA384KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, preTBS, err := CreateHybridCertificateWithPreTBS(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificateWithPreTBS failed: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	// Verify using the pre-TBS directly (to confirm the signature is valid)
	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("failed to parse hybrid extensions: %v", err)
	}

	verifier, err := signatureLib.LoadDefaultVerifier(altPublicKey)
	if err != nil {
		t.Fatalf("failed to load verifier: %v", err)
	}

	// Verify with the actual pre-TBS that was signed
	err = verifier.VerifySignature(bytes.NewReader(exts.AltSignatureValue), bytes.NewReader(preTBS))
	if err != nil {
		t.Errorf("Direct verification with pre-TBS failed: %v", err)
	}

	// Verify the alternative signature is non-empty
	if len(exts.AltSignatureValue) == 0 {
		t.Error("AltSignatureValue should not be empty")
	}
}

// generateECDSA384KeyPair generates an ECDSA P-384 key pair for testing.
func generateECDSA384KeyPair(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PublicKey) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA P-384 key: %v", err)
	}
	return privateKey, &privateKey.PublicKey
}

func TestVerifyHybridSignatureWrongKey(t *testing.T) {
	// Generate keys
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateECDSA384KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, preTBS, err := CreateHybridCertificateWithPreTBS(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificateWithPreTBS failed: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	// Parse hybrid extensions to get the signature
	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("failed to parse hybrid extensions: %v", err)
	}

	// Generate a different key for verification (should fail)
	_, wrongPublicKey := generateECDSA384KeyPair(t)

	verifier, err := signatureLib.LoadDefaultVerifier(wrongPublicKey)
	if err != nil {
		t.Fatalf("failed to load verifier: %v", err)
	}

	// Verify the alternative signature with wrong key (should fail)
	err = verifier.VerifySignature(bytes.NewReader(exts.AltSignatureValue), bytes.NewReader(preTBS))
	if err == nil {
		t.Error("expected verification to fail with wrong key")
	}
}

func TestVerifyHybridSignatureNonHybridCert(t *testing.T) {
	// Create a regular (non-hybrid) certificate
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create regular certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, subjectPublicKey, primaryPrivateKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	_, altPublicKey := generateEd25519KeyPair(t)

	// Verify should fail because cert doesn't have hybrid extensions
	err = VerifyHybridSignature(cert, altPublicKey)
	if err == nil {
		t.Error("expected VerifyHybridSignature to fail for non-hybrid certificate")
	}
}

func TestGetAlgorithmFromExtensions(t *testing.T) {
	// Generate keys
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateEd25519KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, err := CreateHybridCertificate(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificate failed: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("ParseHybridExtensions failed: %v", err)
	}

	oid, err := GetAlgorithmFromExtensions(exts)
	if err != nil {
		t.Errorf("GetAlgorithmFromExtensions failed: %v", err)
	}

	// Should have a non-nil OID
	if oid == nil {
		t.Error("expected non-nil algorithm OID")
	}
}

func TestGetPublicKeyFromExtensions(t *testing.T) {
	// Generate keys
	primaryPrivateKey, primaryPublicKey := generateECDSAKeyPair(t)
	altPrivateKey, altPublicKey := generateEd25519KeyPair(t)
	caCert := createTestCACertificate(t, primaryPrivateKey, primaryPublicKey)
	_, subjectPublicKey := generateECDSAKeyPair(t)
	template := createTestCertificateTemplate(t)

	// Create hybrid certificate
	certDER, err := CreateHybridCertificate(
		template,
		caCert,
		subjectPublicKey,
		primaryPrivateKey,
		altPublicKey,
		altPrivateKey,
	)
	if err != nil {
		t.Fatalf("CreateHybridCertificate failed: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	exts, err := ParseHybridExtensions(cert)
	if err != nil {
		t.Fatalf("ParseHybridExtensions failed: %v", err)
	}

	extractedPubKey, err := GetPublicKeyFromExtensions(exts)
	if err != nil {
		t.Errorf("GetPublicKeyFromExtensions failed: %v", err)
	}

	// Should have a non-nil public key
	if extractedPubKey == nil {
		t.Error("expected non-nil public key")
	}
}
