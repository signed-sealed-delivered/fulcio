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
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/identity"
	rhmtcv1 "github.com/sigstore/protobuf-specs/gen/pb-go/rh/mtc/v1"
	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// rhSubjectPublicKeyInfo is used to extract the algorithm OID from PKIX DER.
type rhSubjectPublicKeyInfo struct {
	Algorithm        rhPkixAlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

type rhPkixAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// MakeRHTBSCertificateLogEntry creates an RHMTC TBSCertificateLogEntry for batch processing.
// The Issuer field is left empty here, it is populated by the batch processor
// once the Rekor log ID is known.
func MakeRHTBSCertificateLogEntry(ctx context.Context, principal identity.Principal, publicKey crypto.PublicKey) (*protobuf.RhMtcTBSCertificateLogEntry, error) {
	subject := principal.Name(ctx)
	if subject == "" {
		return nil, fmt.Errorf("principal has empty subject")
	}

	extensions, err := extractRHMTCExtensions(ctx, principal)
	if err != nil {
		return nil, fmt.Errorf("failed to extract extensions: %w", err)
	}

	keyIdentity, err := cryptoutils.NewRHKeyIdentity(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to hash public key: %w", err)
	}
	pubKeyHash := keyIdentity.ID()

	// Extract the DER-encoded algorithm OID from the rhSubjectPublicKeyInfo.
	// This is the canonical algorithm identifier for the key, per the IETF MTC draft.
	algOIDDER, err := extractRHMTCAlgorithmOIDDER(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to extract algorithm OID: %w", err)
	}

	now := time.Now()
	notBefore := now.Unix()
	notAfter := now.Add(10 * time.Minute).Unix()

	return &protobuf.RhMtcTBSCertificateLogEntry{
		Subject:                   subject,
		Extensions:                extensions,
		PubKeyHash:                pubKeyHash,
		NotBefore:                 notBefore,
		NotAfter:                  notAfter,
		SubjectPublicKeyAlgorithm: algOIDDER,
		// Issuer (log ID) is set by the batch processor after Rekor upload.
	}, nil
}

// extractRHMTCAlgorithmOIDDER extracts and DER-encodes the algorithm OID from the
// rhSubjectPublicKeyInfo of the given public key.
func extractRHMTCAlgorithmOIDDER(pub crypto.PublicKey) ([]byte, error) {
	pkixDER, err := cryptoutils.MarshalPublicKeyToDER(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key to DER: %w", err)
	}

	var spki rhSubjectPublicKeyInfo
	if _, err := asn1.Unmarshal(pkixDER, &spki); err != nil {
		return nil, fmt.Errorf("unmarshal rhSubjectPublicKeyInfo: %w", err)
	}

	oidDER, err := asn1.Marshal(spki.Algorithm.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("marshal algorithm OID: %w", err)
	}

	return oidDER, nil
}

// extractRHMTCExtensions converts Principal extensions to protobuf Extension format.
func extractRHMTCExtensions(ctx context.Context, principal identity.Principal) ([]*protobuf.RhMtcExtension, error) {
	tempCert := &x509.Certificate{}

	if err := principal.Embed(ctx, tempCert); err != nil {
		return nil, fmt.Errorf("failed to embed principal into certificate: %w", err)
	}

	var extensions []*protobuf.RhMtcExtension
	for _, ext := range tempCert.ExtraExtensions {
		oidStr := ext.Id.String()

		extensions = append(extensions, &protobuf.RhMtcExtension{
			Oid:   oidStr,
			Value: ext.Value,
		})
	}

	return extensions, nil
}

// SerializeRHTBSCertificateLogEntry serializes an RHMTC TBSCertificateLogEntry using the
// binary encoding defined in the IETF MTC draft.
func SerializeRHTBSCertificateLogEntry(entry *protobuf.RhMtcTBSCertificateLogEntry) ([]byte, error) {
	certv1Entry := &rhmtcv1.TBSCertificateLogEntry{
		Subject:                   entry.Subject,
		Extensions:                ConvertRHMTCExtensionsToV1(entry.Extensions),
		PubKeyHash:                entry.PubKeyHash,
		NotBefore:                 entry.NotBefore,
		NotAfter:                  entry.NotAfter,
		Issuer:                    entry.Issuer,
		SubjectPublicKeyAlgorithm: entry.SubjectPublicKeyAlgorithm,
	}

	data, err := rhmtc.SerializeTBSCertificateLogEntry(certv1Entry)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize TBSCertificateLogEntry: %w", err)
	}

	return data, nil
}

// ConvertRHMTCExtensionsToV1 converts Fulcio protobuf Extensions to rhmtcv1 Extensions.
func ConvertRHMTCExtensionsToV1(extensions []*protobuf.RhMtcExtension) []*rhmtcv1.Extension {
	if extensions == nil {
		return nil
	}
	result := make([]*rhmtcv1.Extension, len(extensions))
	for i, ext := range extensions {
		result[i] = &rhmtcv1.Extension{
			Oid:   ext.Oid,
			Value: ext.Value,
		}
	}
	return result
}
