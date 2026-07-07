// Copyright 2026 The Sigstore Authors.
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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/mtccrypto"
	"github.com/sigstore/sigstore/pkg/signature"
)

// newTestCA returns a self-signed CA certificate (with a SubjectKeyId, so the
// leaf's AuthorityKeyIdentifier can be derived) and its private key.
func newTestCA(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mtc-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// newTestBatchSigner returns a started MTCSigner with a single ECDSA cosigner.
func newTestBatchSigner(t *testing.T) *signature.MTCSigner {
	t.Helper()
	cosKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cosigner, err := signature.LoadSigner(cosKey, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := signature.NewMTCSigner(signature.MTCSignerConfig{
		LogID:         "fulcio-test",
		LogOrigin:     "https://fulcio.example",
		LogNumber:     1,
		Cosigners:     []signature.CosignerConfig{{Key: cosigner}},
		BatchSize:     1,
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	bs.Start(context.Background())
	t.Cleanup(bs.Stop)
	return bs
}

func TestBuildMTCPrimaryCert(t *testing.T) {
	parent := newTestCA(t)
	bs := newTestBatchSigner(t)

	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sanURI, err := url.Parse("https://github.com/example/repo/.github/workflows/ci.yml@refs/heads/main")
	if err != nil {
		t.Fatal(err)
	}

	// An OIDC issuer claim extension, as principal.Embed would add via Render().
	oidIssuer := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidcValue, err := asn1.MarshalWithParams("https://token.actions.githubusercontent.com", "utf8")
	if err != nil {
		t.Fatal(err)
	}

	// Mirrors ca.MakeX509 + a URI-based principal.Embed.
	template := &x509.Certificate{
		NotBefore:       time.Now(),
		NotAfter:        time.Now().Add(10 * time.Minute),
		SubjectKeyId:    []byte{0xaa, 0xbb, 0xcc, 0xdd},
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		KeyUsage:        x509.KeyUsageDigitalSignature,
		URIs:            []*url.URL{sanURI},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuer, Value: oidcValue}},
	}

	finalDER, err := BuildMTCPrimaryCert(template, parent, subjectKey.Public(), bs)
	if err != nil {
		t.Fatalf("BuildMTCPrimaryCert: %v", err)
	}

	// The hand-rolled TBS must produce a certificate x509 can parse.
	cert, err := x509.ParseCertificate(finalDER)
	if err != nil {
		t.Fatalf("ParseCertificate of MTC-primary cert: %v", err)
	}

	// Outer signatureAlgorithm must be OIDAlgMTCProof.
	var outer struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(finalDER, &outer); err != nil {
		t.Fatalf("unmarshalling outer certificate: %v", err)
	}
	if !outer.SigAlg.Algorithm.Equal(mtccrypto.OIDAlgMTCProof) {
		t.Errorf("signatureAlgorithm = %v, want %v", outer.SigAlg.Algorithm, mtccrypto.OIDAlgMTCProof)
	}

	// Serial number must encode (logNumber<<48)|leafIndex. logNumber=1, first index=0.
	wantSerial := new(big.Int).SetUint64(uint64(1) << 48)
	if cert.SerialNumber.Cmp(wantSerial) != 0 {
		t.Errorf("serialNumber = %s, want %s", cert.SerialNumber, wantSerial)
	}

	// Identity and usage fields must survive the hand-rolled encoding.
	if len(cert.URIs) != 1 || cert.URIs[0].String() != sanURI.String() {
		t.Errorf("SAN URIs = %v, want [%s]", cert.URIs, sanURI)
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		t.Errorf("ExtKeyUsage = %v, want to contain CodeSigning", cert.ExtKeyUsage)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("KeyUsage = %v, want DigitalSignature", cert.KeyUsage)
	}
	if !slices.Equal(cert.SubjectKeyId, template.SubjectKeyId) {
		t.Errorf("SubjectKeyId = %x, want %x", cert.SubjectKeyId, template.SubjectKeyId)
	}
	if !slices.Equal(cert.AuthorityKeyId, parent.SubjectKeyId) {
		t.Errorf("AuthorityKeyId = %x, want %x", cert.AuthorityKeyId, parent.SubjectKeyId)
	}

	// SAN must be marked critical (empty subject).
	sanCritical := false
	oidcPresent := false
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidExtensionSubjectAltName):
			sanCritical = ext.Critical
		case ext.Id.Equal(oidIssuer):
			oidcPresent = true
		}
	}
	if !sanCritical {
		t.Error("SubjectAltName extension must be critical")
	}
	if !oidcPresent {
		t.Error("OIDC issuer extension was not carried through")
	}

	// The MTCProof in signatureValue must verify against the leaf TBS at its index.
	leafIndex := cert.SerialNumber.Uint64() & ((uint64(1) << 48) - 1)
	verifier, err := signature.LoadDefaultVerifier(bs.Anchor())
	if err != nil {
		t.Fatalf("LoadDefaultVerifier: %v", err)
	}
	bv, ok := verifier.(signature.BatchVerifier)
	if !ok {
		t.Fatalf("verifier %T does not implement BatchVerifier", verifier)
	}
	if err := bv.BatchVerify(cert.Signature, cert.RawTBSCertificate, leafIndex); err != nil {
		t.Errorf("BatchVerify of issued MTC-primary cert: %v", err)
	}
}
