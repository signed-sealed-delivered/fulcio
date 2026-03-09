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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// CreateHybridCertificate creates an X.509 certificate with ITU-T X.509 (2019)
// hybrid extensions, containing both a primary signature and an alternative
// signature from a different algorithm.
//
// The process follows ITU-T X.509 (2019) Annex K:
// 1. Add SubjectAltPublicKeyInfo extension with CA's alternative public key
// 2. Add AltSignatureAlgorithm extension identifying the alternative algorithm
// 3. Build pre-TBS certificate (without AltSignatureValue)
// 4. Sign pre-TBS with alternative key to create the alternative signature
// 5. Add AltSignatureValue extension with the alternative signature
// 6. Sign the complete certificate with the primary key
func CreateHybridCertificate(
	template *x509.Certificate,
	parent *x509.Certificate,
	publicKey crypto.PublicKey,
	primarySigner crypto.Signer,
	altPublicKey crypto.PublicKey,
	altSigner crypto.Signer,
) ([]byte, error) {
	// Validate inputs
	if template == nil {
		return nil, fmt.Errorf("certificate template is required")
	}
	if parent == nil {
		return nil, fmt.Errorf("parent certificate is required")
	}
	if primarySigner == nil {
		return nil, fmt.Errorf("primary signer is required")
	}
	if altPublicKey == nil {
		return nil, fmt.Errorf("alternative public key is required")
	}
	if altSigner == nil {
		return nil, fmt.Errorf("alternative signer is required")
	}

	// Step 1: Create SubjectAltPublicKeyInfo extension
	subjectAltPKI, err := createSubjectAltPublicKeyInfo(altPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create SubjectAltPublicKeyInfo: %w", err)
	}

	// Step 2: Create AltSignatureAlgorithm extension
	altSigAlg, err := createAltSignatureAlgorithm(altPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}

	// Add extensions to template (but not AltSignatureValue yet)
	template.ExtraExtensions = append(template.ExtraExtensions,
		pkix.Extension{
			Id:       OIDSubjectAltPublicKeyInfo,
			Critical: false,
			Value:    subjectAltPKI,
		},
		pkix.Extension{
			Id:       OIDAlternativeSignatureAlgorithm,
			Critical: false,
			Value:    altSigAlg,
		},
	)

	// Step 3: Build pre-TBS certificate for alternative signing
	preTBSBytes, err := buildPreTBSCertificate(template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to build pre-TBS certificate: %w", err)
	}

	// Step 4: Sign pre-TBS with alternative key
	altSignature, err := signWithKey(altSigner, preTBSBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create alternative signature: %w", err)
	}

	// Step 5: Add AltSignatureValue extension
	altSigValue, err := asn1.Marshal(asn1.BitString{
		Bytes:     altSignature,
		BitLength: len(altSignature) * 8,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AltSignatureValue: %w", err)
	}

	template.ExtraExtensions = append(template.ExtraExtensions,
		pkix.Extension{
			Id:       OIDAlternativeSignatureValue,
			Critical: false,
			Value:    altSigValue,
		},
	)

	// Step 6: Create the final certificate with primary signature
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	return certDER, nil
}

// CreateHybridCertificateWithPreTBS is like CreateHybridCertificate but also returns
// the pre-TBS bytes that were signed with the alternative key. This is useful for
// testing and debugging verification.
func CreateHybridCertificateWithPreTBS(
	template *x509.Certificate,
	parent *x509.Certificate,
	publicKey crypto.PublicKey,
	primarySigner crypto.Signer,
	altPublicKey crypto.PublicKey,
	altSigner crypto.Signer,
) (certDER []byte, preTBS []byte, err error) {
	// Validate inputs
	if template == nil {
		return nil, nil, fmt.Errorf("certificate template is required")
	}
	if parent == nil {
		return nil, nil, fmt.Errorf("parent certificate is required")
	}
	if primarySigner == nil {
		return nil, nil, fmt.Errorf("primary signer is required")
	}
	if altPublicKey == nil {
		return nil, nil, fmt.Errorf("alternative public key is required")
	}
	if altSigner == nil {
		return nil, nil, fmt.Errorf("alternative signer is required")
	}

	// Step 1: Create SubjectAltPublicKeyInfo extension
	subjectAltPKI, err := createSubjectAltPublicKeyInfo(altPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create SubjectAltPublicKeyInfo: %w", err)
	}

	// Step 2: Create AltSignatureAlgorithm extension
	altSigAlg, err := createAltSignatureAlgorithm(altPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}

	// Add extensions to template (but not AltSignatureValue yet)
	template.ExtraExtensions = append(template.ExtraExtensions,
		pkix.Extension{
			Id:       OIDSubjectAltPublicKeyInfo,
			Critical: false,
			Value:    subjectAltPKI,
		},
		pkix.Extension{
			Id:       OIDAlternativeSignatureAlgorithm,
			Critical: false,
			Value:    altSigAlg,
		},
	)

	// Step 3: Build pre-TBS certificate for alternative signing
	preTBS, err = buildPreTBSCertificate(template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build pre-TBS certificate: %w", err)
	}

	// Step 4: Sign pre-TBS with alternative key
	altSignature, err := signWithKey(altSigner, preTBS)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create alternative signature: %w", err)
	}

	// Step 5: Add AltSignatureValue extension
	altSigValue, err := asn1.Marshal(asn1.BitString{
		Bytes:     altSignature,
		BitLength: len(altSignature) * 8,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal AltSignatureValue: %w", err)
	}

	template.ExtraExtensions = append(template.ExtraExtensions,
		pkix.Extension{
			Id:       OIDAlternativeSignatureValue,
			Critical: false,
			Value:    altSigValue,
		},
	)

	// Step 6: Create the final certificate with primary signature
	certDER, err = x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	return certDER, preTBS, nil
}

// BuildVerificationPreTBS is an exported wrapper for buildVerificationPreTBS for testing.
func BuildVerificationPreTBS(cert *x509.Certificate) ([]byte, error) {
	return buildVerificationPreTBS(cert)
}

// createSubjectAltPublicKeyInfo creates the DER-encoded SubjectPublicKeyInfo
// for the CA's alternative public key.
func createSubjectAltPublicKeyInfo(altPubKey crypto.PublicKey) ([]byte, error) {
	// Use cryptoutils to marshal the public key to DER format
	derBytes, err := cryptoutils.MarshalPublicKeyToDER(altPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal alternative public key: %w", err)
	}

	// The SubjectPublicKeyInfo is already in DER format from MarshalPublicKeyToDER
	return derBytes, nil
}

// createAltSignatureAlgorithm creates the DER-encoded AlgorithmIdentifier
// for the alternative signature algorithm.
func createAltSignatureAlgorithm(altPubKey crypto.PublicKey) ([]byte, error) {
	// Get the algorithm OID from the public key
	oid, err := getAlgorithmOID(altPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm OID: %w", err)
	}

	alg := AlternativeSignatureAlgorithm{
		Algorithm: oid,
	}

	return asn1.Marshal(alg)
}

// getAlgorithmOID returns the ASN.1 OID for the signature algorithm based on
// the public key type. This is used to populate the AltSignatureAlgorithm extension.
func getAlgorithmOID(pubKey crypto.PublicKey) (asn1.ObjectIdentifier, error) {
	// Get the algorithm details which will tell us the algorithm type
	algDetails, err := signature.GetDefaultAlgorithmDetails(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm details: %w", err)
	}

	// Get the OID from the algorithm details
	oid := algDetails.GetOID()
	if oid == nil {
		return nil, fmt.Errorf("no OID defined for algorithm: %v", algDetails.GetSignatureAlgorithm())
	}

	return oid, nil
}

// buildPreTBSCertificate creates a temporary certificate to extract the TBS
// (To-Be-Signed) bytes for the alternative signature. This is the certificate
// content without the AltSignatureValue extension.
func buildPreTBSCertificate(
	template *x509.Certificate,
	parent *x509.Certificate,
	publicKey crypto.PublicKey,
	primarySigner crypto.Signer,
) ([]byte, error) {
	// Create a temporary certificate
	tempCertDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, err
	}

	// Parse the certificate to get its structure
	cert, err := x509.ParseCertificate(tempCertDER)
	if err != nil {
		return nil, err
	}

	// The TBS is the RawTBSCertificate field
	return cert.RawTBSCertificate, nil
}

// signWithKey signs the data using the provided signer.
// It uses the signature package to load a signer with the appropriate hash function.
func signWithKey(signer crypto.Signer, data []byte) ([]byte, error) {
	// Load a signature.Signer using the default algorithm for this key type
	sigSigner, err := signature.LoadDefaultSigner(signer)
	if err != nil {
		return nil, fmt.Errorf("failed to load signer: %w", err)
	}

	// Sign the data
	return sigSigner.SignMessage(bytes.NewReader(data))
}

// VerifyHybridSignature verifies the alternative signature in a hybrid certificate.
func VerifyHybridSignature(cert *x509.Certificate, altPublicKey crypto.PublicKey) error {
	// Parse hybrid extensions
	hybridExts, err := ParseHybridExtensions(cert)
	if err != nil {
		return fmt.Errorf("failed to parse hybrid extensions: %w", err)
	}

	if !hybridExts.IsComplete() {
		return fmt.Errorf("certificate does not have complete hybrid extensions")
	}

	// Build the pre-TBS by removing the AltSignatureValue extension
	preTBS, err := buildVerificationPreTBS(cert)
	if err != nil {
		return fmt.Errorf("failed to build pre-TBS for verification: %w", err)
	}

	// Load a verifier for the alternative public key
	verifier, err := signature.LoadDefaultVerifier(altPublicKey)
	if err != nil {
		return fmt.Errorf("failed to load verifier: %w", err)
	}

	// Verify the alternative signature
	if err := verifier.VerifySignature(bytes.NewReader(hybridExts.AltSignatureValue), bytes.NewReader(preTBS)); err != nil {
		return fmt.Errorf("alternative signature verification failed: %w", err)
	}

	return nil
}

// buildVerificationPreTBS reconstructs the pre-TBS bytes for signature verification.
// This involves removing the AltSignatureValue extension from the certificate
// and re-encoding the TBS structure.
//
// Per ITU-T X.509 (2019) Annex K, the alternative signature is computed over
// the TBS certificate that contains SubjectAltPublicKeyInfo and AltSignatureAlgorithm
// extensions, but NOT the AltSignatureValue extension.
func buildVerificationPreTBS(cert *x509.Certificate) ([]byte, error) {
	// We need to recreate the TBS without the AltSignatureValue extension.
	// This requires parsing the raw TBS, removing the extension, and re-encoding.

	// Parse the TBS certificate structure
	var tbsCert tbsCertificate
	rest, err := asn1.Unmarshal(cert.RawTBSCertificate, &tbsCert)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal TBS certificate: %w", err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("trailing data after TBS certificate")
	}

	// Filter out the AltSignatureValue extension
	var filteredExtensions []pkix.Extension
	for _, ext := range tbsCert.Extensions {
		if !ext.Id.Equal(OIDAlternativeSignatureValue) {
			filteredExtensions = append(filteredExtensions, ext)
		}
	}
	tbsCert.Extensions = filteredExtensions

	// Re-encode the TBS certificate without AltSignatureValue
	preTBSBytes, err := asn1.Marshal(tbsCert)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal pre-TBS certificate: %w", err)
	}

	return preTBSBytes, nil
}

// tbsCertificate represents the TBS (To-Be-Signed) portion of an X.509 certificate.
// This is used internally for ASN.1 parsing and manipulation.
type tbsCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           validity
	Subject            asn1.RawValue
	PublicKey          publicKeyInfo
	IssuerUniqueId     asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueId    asn1.BitString   `asn1:"optional,tag:2"`
	Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

// validity represents the NotBefore and NotAfter fields.
type validity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

// publicKeyInfo represents the SubjectPublicKeyInfo field.
type publicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// GetAlgorithmFromExtensions extracts the alternative algorithm OID from
// parsed hybrid extensions.
func GetAlgorithmFromExtensions(exts *HybridExtensions) (asn1.ObjectIdentifier, error) {
	if exts == nil || exts.AltSignatureAlgorithm == nil {
		return nil, fmt.Errorf("no alternative signature algorithm extension found")
	}
	return exts.AltSignatureAlgorithm.Algorithm, nil
}

// GetPublicKeyFromExtensions extracts the alternative public key from
// parsed hybrid extensions.
func GetPublicKeyFromExtensions(exts *HybridExtensions) (crypto.PublicKey, error) {
	if exts == nil || exts.SubjectAltPublicKeyInfo == nil {
		return nil, fmt.Errorf("no subject alternative public key info extension found")
	}

	// The SubjectAltPublicKeyInfo contains the DER-encoded public key
	derBytes, err := asn1.Marshal(*exts.SubjectAltPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SubjectAltPublicKeyInfo: %w", err)
	}

	return cryptoutils.UnmarshalDERToPublicKey(derBytes)
}
