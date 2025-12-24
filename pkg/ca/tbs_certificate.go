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
// WITHOUT WARRANTIES OR CONDITIONS OF the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ca

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/identity"
	certificatev1 "github.com/sigstore/protobuf-specs/gen/pb-go/certificate/v1"
	"github.com/sigstore/sigstore-go/pkg/mtc"
)

// MakeTBSCertificateLogEntry creates a TBSCertificateLogEntry for Merkle Tree Certificate batching.
func MakeTBSCertificateLogEntry(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*protobuf.TBSCertificateLogEntry, error) {
	subject := principal.Name(ctx)
	if subject == "" {
		return nil, fmt.Errorf("principal has empty subject")
	}

	extensions, err := extractExtensions(ctx, principal)
	if err != nil {
		return nil, fmt.Errorf("failed to extract extensions: %w", err)
	}

	pubKeyHash, err := HashPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to hash public key: %w", err)
	}

	now := time.Now()
	notBefore := now.Unix()
	notAfter := now.Add(10 * time.Minute).Unix()

	return &protobuf.TBSCertificateLogEntry{
		Subject:    subject,
		Extensions: extensions,
		PubKeyHash: pubKeyHash,
		NotBefore:  notBefore,
		NotAfter:   notAfter,
	}, nil
}

// extractExtensions converts Principal extensions to protobuf Extension format.
func extractExtensions(ctx context.Context, principal identity.Principal) ([]*protobuf.Extension, error) {
	tempCert := &x509.Certificate{}

	if err := principal.Embed(ctx, tempCert); err != nil {
		return nil, fmt.Errorf("failed to embed principal into certificate: %w", err)
	}

	var extensions []*protobuf.Extension
	for _, ext := range tempCert.ExtraExtensions {
		oidStr := ext.Id.String()

		extensions = append(extensions, &protobuf.Extension{
			Oid:   oidStr,
			Value: ext.Value,
		})
	}

	return extensions, nil
}

// SerializeTBSCertificateLogEntry canonically serializes a TBSCertificateLogEntry using RFC 8785 JCS.
func SerializeTBSCertificateLogEntry(entry *protobuf.TBSCertificateLogEntry) ([]byte, error) {
	certv1Entry := &certificatev1.TBSCertificateLogEntry{
		Subject:    entry.Subject,
		Extensions: convertExtensionsToV1(entry.Extensions),
		PubKeyHash: entry.PubKeyHash,
		NotBefore:  entry.NotBefore,
		NotAfter:   entry.NotAfter,
	}

	data, err := mtc.SerializeTBSCertificateLogEntry(certv1Entry)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize TBSCertificateLogEntry: %w", err)
	}

	return data, nil
}

// convertExtensionsToV1 converts Fulcio protobuf Extensions to certificatev1 Extensions.
func convertExtensionsToV1(extensions []*protobuf.Extension) []*certificatev1.Extension {
	if extensions == nil {
		return nil
	}
	result := make([]*certificatev1.Extension, len(extensions))
	for i, ext := range extensions {
		result[i] = &certificatev1.Extension{
			Oid:   ext.Oid,
			Value: ext.Value,
		}
	}
	return result
}
