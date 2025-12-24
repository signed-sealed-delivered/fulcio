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

package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"testing"

	"github.com/sigstore/fulcio/pkg/certificate"
)

// mockPrincipal implements identity.Principal for testing
type mockPrincipal struct {
	name       string
	extensions []pkix.Extension
}

func (m *mockPrincipal) Name(ctx context.Context) string {
	return m.name
}

func (m *mockPrincipal) Embed(ctx context.Context, cert *x509.Certificate) error {
	cert.ExtraExtensions = m.extensions
	return nil
}

func TestMakeTBSCertificateLogEntry(t *testing.T) {
	ctx := context.Background()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	pubKey := &priv.PublicKey

	testOID := certificate.OIDIssuerV2

	principal := &mockPrincipal{
		name: "user@example.com",
		extensions: []pkix.Extension{
			{
				Id:    testOID,
				Value: []byte("https://accounts.google.com"),
			},
		},
	}

	entry, err := MakeTBSCertificateLogEntry(ctx, principal, pubKey)
	if err != nil {
		t.Fatalf("MakeTBSCertificateLogEntry() error = %v", err)
	}

	if entry.Subject != "user@example.com" {
		t.Errorf("Subject = %s, want user@example.com", entry.Subject)
	}

	if len(entry.PubKeyHash) != 32 {
		t.Errorf("PubKeyHash length = %d, want 32", len(entry.PubKeyHash))
	}

	expectedHash, err := HashPublicKey(pubKey)
	if err != nil {
		t.Fatalf("failed to compute expected hash: %v", err)
	}
	if string(entry.PubKeyHash) != string(expectedHash) {
		t.Error("PubKeyHash doesn't match expected value")
	}

	if entry.NotBefore == 0 {
		t.Error("NotBefore is zero")
	}
	if entry.NotAfter == 0 {
		t.Error("NotAfter is zero")
	}
	if entry.NotAfter <= entry.NotBefore {
		t.Error("NotAfter should be after NotBefore")
	}

	duration := entry.NotAfter - entry.NotBefore
	expectedDuration := int64(10 * 60)
	if duration != expectedDuration {
		t.Errorf("Validity duration = %d seconds, wanted %d seconds", duration, expectedDuration)
	}

	if len(entry.Extensions) != 1 {
		t.Errorf("Extensions count = %d, want 1", len(entry.Extensions))
	}
	if len(entry.Extensions) > 0 {
		if entry.Extensions[0].Oid != testOID.String() {
			t.Errorf("Extension OID = %s, want %s", entry.Extensions[0].Oid, testOID.String())
		}
		if string(entry.Extensions[0].Value) != "https://accounts.google.com" {
			t.Errorf("Extension Value = %s, want https://accounts.google.com", entry.Extensions[0].Value)
		}
	}
}

func TestSerializeTBSCertificateLogEntry(t *testing.T) {
	ctx := context.Background()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	pubKey := &priv.PublicKey

	principal := &mockPrincipal{
		name:       "test@example.com",
		extensions: []pkix.Extension{},
	}

	entry, err := MakeTBSCertificateLogEntry(ctx, principal, pubKey)
	if err != nil {
		t.Fatalf("MakeTBSCertificateLogEntry() error = %v", err)
	}

	data, err := SerializeTBSCertificateLogEntry(entry)
	if err != nil {
		t.Fatalf("SerializeTBSCertificateLogEntry() error = %v", err)
	}

	if len(data) == 0 {
		t.Error("Serialized data is empty")
	}

	// Verify deterministic serialization - same entry should produce same bytes
	data2, err := SerializeTBSCertificateLogEntry(entry)
	if err != nil {
		t.Fatalf("SerializeTBSCertificateLogEntry() second call error = %v", err)
	}

	if !bytes.Equal(data, data2) {
		t.Error("Serialization is not deterministic")
		t.Logf("First:  %s", string(data))
		t.Logf("Second: %s", string(data2))
	}

	// Verify the output is valid JSON (JCS is JSON-based)
	var jsonMap map[string]interface{}
	if err := json.Unmarshal(data, &jsonMap); err != nil {
		t.Fatalf("Serialized data is not valid JSON: %v", err)
	}

	// Verify expected fields are present
	if _, ok := jsonMap["subject"]; !ok {
		t.Error("Missing 'subject' field in JSON")
	}
	if _, ok := jsonMap["pubKeyHash"]; !ok {
		t.Error("Missing 'pubKeyHash' field in JSON")
	}
	if _, ok := jsonMap["notBefore"]; !ok {
		t.Error("Missing 'notBefore' field in JSON")
	}
	if _, ok := jsonMap["notAfter"]; !ok {
		t.Error("Missing 'notAfter' field in JSON")
	}

	// Verify subject matches
	if subject, ok := jsonMap["subject"].(string); ok {
		if subject != entry.Subject {
			t.Errorf("Subject mismatch: got %s, want %s", subject, entry.Subject)
		}
	} else {
		t.Error("Subject is not a string in JSON")
	}
}

func TestExtractExtensions(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		principal      *mockPrincipal
		wantExtCount   int
		wantFirstOID   string
		wantFirstValue string
	}{
		{
			name: "No extensions",
			principal: &mockPrincipal{
				name:       "test@example.com",
				extensions: []pkix.Extension{},
			},
			wantExtCount: 0,
		},
		{
			name: "Single extension",
			principal: &mockPrincipal{
				name: "test@example.com",
				extensions: []pkix.Extension{
					{
						Id:    certificate.OIDIssuerV2,
						Value: []byte("https://token.actions.githubusercontent.com"),
					},
				},
			},
			wantExtCount:   1,
			wantFirstOID:   certificate.OIDIssuerV2.String(),
			wantFirstValue: "https://token.actions.githubusercontent.com",
		},
		{
			name: "Multiple extensions",
			principal: &mockPrincipal{
				name: "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main",
				extensions: []pkix.Extension{
					{
						Id:    certificate.OIDIssuerV2,
						Value: []byte("https://token.actions.githubusercontent.com"),
					},
					{
						Id:    certificate.OIDBuildTrigger,
						Value: []byte("push"),
					},
					{
						Id:    certificate.OIDSourceRepositoryDigest,
						Value: []byte("abc123def456"),
					},
				},
			},
			wantExtCount: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extensions, err := extractExtensions(ctx, tt.principal)
			if err != nil {
				t.Fatalf("extractExtensions() error = %v", err)
			}

			if len(extensions) != tt.wantExtCount {
				t.Errorf("Extensions count = %d, want %d", len(extensions), tt.wantExtCount)
			}

			if tt.wantExtCount > 0 && len(extensions) > 0 {
				if tt.wantFirstOID != "" && extensions[0].Oid != tt.wantFirstOID {
					t.Errorf("First extension OID = %s, want %s", extensions[0].Oid, tt.wantFirstOID)
				}
				if tt.wantFirstValue != "" && string(extensions[0].Value) != tt.wantFirstValue {
					t.Errorf("First extension Value = %s, want %s", extensions[0].Value, tt.wantFirstValue)
				}
			}
		})
	}
}
