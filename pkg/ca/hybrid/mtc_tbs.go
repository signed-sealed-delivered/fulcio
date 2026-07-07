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
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

// The MTC-primary TBSCertificate is built by hand rather than via
// x509.CreateCertificate: CreateCertificate derives the signatureAlgorithm from
// the signer's key type and cannot emit OIDAlgMTCProof, and its internal TBS
// helpers are unexported. Encoding the leaf ourselves lets the batch signer's
// BuildLeaf callback stamp the assigned leaf index into the serial number and
// produce the exact bytes that are hashed as the Merkle leaf and returned to
// assemble the final certificate.

var (
	oidExtensionSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidExtensionKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtensionSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtensionAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtensionExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// extKeyUsageOIDs maps ExtKeyUsage values to their OIDs.
// Fulcio leaves carry only CodeSigning.
var extKeyUsageOIDs = map[x509.ExtKeyUsage]asn1.ObjectIdentifier{
	x509.ExtKeyUsageCodeSigning: {1, 3, 6, 1, 5, 5, 7, 3, 3},
}

// mtcValidity mirrors the validity SEQUENCE of a TBSCertificate. encoding/asn1
// emits each time as UTCTime (years 1950-2049) or GeneralizedTime otherwise,
// matching crypto/x509.
type mtcValidity struct {
	NotBefore, NotAfter time.Time
}

// mtcTBSCertificate mirrors the fields of crypto/x509's unexported
// tbsCertificate that a Fulcio leaf populates. issuerUniqueID and
// subjectUniqueID (tags 1 and 2) are intentionally absent: Fulcio certificates
// never set them.
type mtcTBSCertificate struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           mtcValidity
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

// buildMTCTBSCertificate marshals the DER TBSCertificate for an MTC-primary leaf
// with signatureAlgorithm = OIDAlgMTCProof and the given serial number. All other
// fields come from template (as produced by ca.MakeX509 + principal.Embed) and
// parent (the issuing CA certificate). extraExts are appended after the standard
// leaf extensions; callers use this to inject the CT poison extension.
// The returned bytes are the exact leaf hashed into the Merkle tree and wrapped
// by assembleCert.
func buildMTCTBSCertificate(template, parent *x509.Certificate, publicKey crypto.PublicKey, serialNumber *big.Int, extraExts []pkix.Extension) ([]byte, error) {
	spkiDER, err := cryptoutils.MarshalPublicKeyToDER(publicKey)
	if err != nil {
		return nil, fmt.Errorf("marshalling subject public key: %w", err)
	}

	subjectDER := template.RawSubject
	if len(subjectDER) == 0 {
		subjectDER, err = asn1.Marshal(template.Subject.ToRDNSequence())
		if err != nil {
			return nil, fmt.Errorf("marshalling subject: %w", err)
		}
	}

	issuerDER := parent.RawSubject
	if len(issuerDER) == 0 {
		issuerDER, err = asn1.Marshal(parent.Subject.ToRDNSequence())
		if err != nil {
			return nil, fmt.Errorf("marshalling issuer: %w", err)
		}
	}

	extensions, err := buildMTCLeafExtensions(template, parent)
	if err != nil {
		return nil, err
	}
	extensions = append(extensions, extraExts...)

	tbs := mtcTBSCertificate{
		Version:            2, // v3
		SerialNumber:       serialNumber,
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: mtccrypto.OIDAlgMTCProof},
		Issuer:             asn1.RawValue{FullBytes: issuerDER},
		Validity:           mtcValidity{NotBefore: template.NotBefore.UTC(), NotAfter: template.NotAfter.UTC()},
		Subject:            asn1.RawValue{FullBytes: subjectDER},
		PublicKey:          asn1.RawValue{FullBytes: spkiDER},
		Extensions:         extensions,
	}

	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("marshalling TBSCertificate: %w", err)
	}
	return tbsDER, nil
}

// buildMTCLeafExtensions encodes the extension set of a Fulcio leaf certificate:
// KeyUsage, ExtKeyUsage, SubjectKeyIdentifier and AuthorityKeyIdentifier from the
// template/parent typed fields, the SubjectAltName from the template's typed SAN
// fields (when present), and any extensions principal.Embed already encoded
// (OIDC claims, and the OtherName SAN for username principals).
func buildMTCLeafExtensions(template, parent *x509.Certificate) ([]pkix.Extension, error) {
	var exts []pkix.Extension

	if template.KeyUsage != 0 {
		ext, err := marshalKeyUsage(template.KeyUsage)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}

	if len(template.ExtKeyUsage) > 0 {
		ext, err := marshalExtKeyUsage(template.ExtKeyUsage)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}

	if len(template.SubjectKeyId) > 0 {
		value, err := asn1.Marshal(template.SubjectKeyId)
		if err != nil {
			return nil, fmt.Errorf("marshalling subject key id: %w", err)
		}
		exts = append(exts, pkix.Extension{Id: oidExtensionSubjectKeyID, Value: value})
	}

	if len(parent.SubjectKeyId) > 0 {
		value, err := asn1.Marshal(authKeyID{ID: parent.SubjectKeyId})
		if err != nil {
			return nil, fmt.Errorf("marshalling authority key id: %w", err)
		}
		exts = append(exts, pkix.Extension{Id: oidExtensionAuthorityKeyID, Value: value})
	}

	hasTypedSAN := len(template.DNSNames) > 0 || len(template.EmailAddresses) > 0 ||
		len(template.IPAddresses) > 0 || len(template.URIs) > 0
	if hasTypedSAN {
		for _, ext := range template.ExtraExtensions {
			if ext.Id.Equal(oidExtensionSubjectAltName) {
				return nil, fmt.Errorf("SubjectAltName present in both typed fields and ExtraExtensions")
			}
		}
		value, err := marshalSANs(template.DNSNames, template.EmailAddresses, template.IPAddresses, template.URIs)
		if err != nil {
			return nil, err
		}
		// A Fulcio leaf has an empty subject, so the SAN must be critical.
		exts = append(exts, pkix.Extension{Id: oidExtensionSubjectAltName, Critical: true, Value: value})
	}

	exts = append(exts, template.ExtraExtensions...)
	return exts, nil
}

// authKeyID mirrors the AuthorityKeyIdentifier SEQUENCE { keyIdentifier [0] }.
type authKeyID struct {
	ID []byte `asn1:"optional,tag:0"`
}

// marshalKeyUsage encodes a KeyUsage extension (critical) as a DER BIT STRING,
// matching crypto/x509.
func marshalKeyUsage(ku x509.KeyUsage) (pkix.Extension, error) {
	var a [2]byte
	a[0] = reverseBitsInAByte(byte(ku))
	a[1] = reverseBitsInAByte(byte(ku >> 8))

	l := 1
	if a[1] != 0 {
		l = 2
	}
	bitString := a[:l]
	value, err := asn1.Marshal(asn1.BitString{Bytes: bitString, BitLength: asn1BitLength(bitString)})
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshalling key usage: %w", err)
	}
	return pkix.Extension{Id: oidExtensionKeyUsage, Critical: true, Value: value}, nil
}

// marshalExtKeyUsage encodes an ExtendedKeyUsage extension as a SEQUENCE of OIDs.
func marshalExtKeyUsage(usages []x509.ExtKeyUsage) (pkix.Extension, error) {
	oids := make([]asn1.ObjectIdentifier, 0, len(usages))
	for _, u := range usages {
		oid, ok := extKeyUsageOIDs[u]
		if !ok {
			return pkix.Extension{}, fmt.Errorf("unsupported extended key usage %d in MTC leaf", u)
		}
		oids = append(oids, oid)
	}
	value, err := asn1.Marshal(oids)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshalling extended key usage: %w", err)
	}
	return pkix.Extension{Id: oidExtensionExtendedKeyUsage, Value: value}, nil
}

// SAN GeneralName context tags (RFC 5280 section 4.2.1.6).
const (
	nameTypeEmail = 1
	nameTypeDNS   = 2
	nameTypeURI   = 6
	nameTypeIP    = 7
)

// marshalSANs encodes a SubjectAltName GeneralNames value from typed name fields,
// matching crypto/x509's marshalSANs.
func marshalSANs(dnsNames, emailAddresses []string, ipAddresses []net.IP, uris []*url.URL) ([]byte, error) {
	var rawValues []asn1.RawValue
	for _, name := range dnsNames {
		rawValues = append(rawValues, asn1.RawValue{Tag: nameTypeDNS, Class: asn1.ClassContextSpecific, Bytes: []byte(name)})
	}
	for _, email := range emailAddresses {
		rawValues = append(rawValues, asn1.RawValue{Tag: nameTypeEmail, Class: asn1.ClassContextSpecific, Bytes: []byte(email)})
	}
	for _, rawIP := range ipAddresses {
		// If possible, we always want to encode IPv4 addresses in 4 bytes.
		ip := rawIP.To4()
		if ip == nil {
			ip = rawIP
		}
		rawValues = append(rawValues, asn1.RawValue{Tag: nameTypeIP, Class: asn1.ClassContextSpecific, Bytes: ip})
	}
	for _, uri := range uris {
		rawValues = append(rawValues, asn1.RawValue{Tag: nameTypeURI, Class: asn1.ClassContextSpecific, Bytes: []byte(uri.String())})
	}
	return asn1.Marshal(rawValues)
}

// reverseBitsInAByte reverses the bit order of a byte (crypto/x509 helper).
func reverseBitsInAByte(in byte) byte {
	b1 := in>>4 | in<<4
	b2 := b1>>2&0x33 | b1<<2&0xcc
	b3 := b2>>1&0x55 | b2<<1&0xaa
	return b3
}

// asn1BitLength returns the bit length of a bit string with trailing zero bits
// removed (crypto/x509 helper).
func asn1BitLength(bitString []byte) int {
	bitLen := len(bitString) * 8
	for i := range bitString {
		b := bitString[len(bitString)-i-1]
		for bit := uint(0); bit < 8; bit++ {
			if (b>>bit)&1 == 1 {
				return bitLen
			}
			bitLen--
		}
	}
	return 0
}
