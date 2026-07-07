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
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"

	ct "github.com/google/certificate-transparency-go"
	cttls "github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	"github.com/sigstore/fulcio/pkg/ca"
	"github.com/sigstore/fulcio/pkg/ctl"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
	"github.com/sigstore/sigstore/pkg/signature"
)

// buildMTCSCTListExtension encodes one or more SCTs into a SignedCertificateTimestampList
// extension (OID 1.3.6.1.4.1.11129.2.4.2, not critical) for embedding in a final TBS.
func buildMTCSCTListExtension(scts []*ct.SignedCertificateTimestamp) (pkix.Extension, error) {
	list := ctx509.SignedCertificateTimestampList{}
	for _, sct := range scts {
		sctBytes, err := cttls.Marshal(*sct)
		if err != nil {
			return pkix.Extension{}, fmt.Errorf("marshalling SCT: %w", err)
		}
		list.SCTList = append(list.SCTList, ctx509.SerializedSCT{Val: sctBytes})
	}
	listBytes, err := cttls.Marshal(list)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshalling SCT list: %w", err)
	}
	extBytes, err := asn1.Marshal(listBytes)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshalling SCT list extension: %w", err)
	}
	return pkix.Extension{Id: ca.OIDExtensionCTSCT, Value: extBytes}, nil
}

// CreateHybridCertificate creates an X.509 certificate with ITU-T X.509 (2019)
// dual-key extensions (non-CT path). For the embedded-SCT path, the pre-cert is built
// by BaseCA and IssueFinalCertificate adds AltSignatureValue inline after the SCT.
func CreateHybridCertificate(template *x509.Certificate, parent *x509.Certificate, publicKey crypto.PublicKey,
	altPublicKey crypto.PublicKey, primarySigner crypto.Signer, altSigner signature.Signer) ([]byte, error) {
	if template == nil {
		return nil, fmt.Errorf("certificate template is required")
	}
	if parent == nil {
		return nil, fmt.Errorf("parent certificate is required")
	}
	if primarySigner == nil {
		return nil, fmt.Errorf("primary signer is required")
	}
	if altSigner == nil {
		return nil, fmt.Errorf("alternative signer is required")
	}

	if altPublicKey != nil {
		ext, err := ca.SubjectAltPublicKeyInfoExtension(altPublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create SubjectAltPublicKeyInfo: %w", err)
		}
		template.ExtraExtensions = append(template.ExtraExtensions, ext)
	}

	altPub, err := altSigner.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("getting alt public key: %w", err)
	}
	altSigAlg, err := createAltSignatureAlgorithm(altPub)
	if err != nil {
		return nil, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:    cryptoutils.OIDAlternativeSignatureAlgorithm,
		Value: altSigAlg,
	})

	preTBSBytes, err := buildPreTBSCertificate(template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to build pre-TBS certificate: %w", err)
	}

	altSignature, err := altSigner.SignMessage(bytes.NewReader(preTBSBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create alternative signature: %w", err)
	}

	altSigValue, err := asn1.Marshal(asn1.BitString{
		Bytes:     altSignature,
		BitLength: len(altSignature) * 8,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AltSignatureValue: %w", err)
	}

	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
		Id:    cryptoutils.OIDAlternativeSignatureValue,
		Value: altSigValue,
	})

	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	return certDER, nil
}

// VerifyHybridSignature verifies the alternative signature in a hybrid certificate.
func VerifyHybridSignature(cert *x509.Certificate, altPublicKey crypto.PublicKey) error {
	altExts, err := cryptoutils.ParseAltExtensions(cert)
	if err != nil {
		return fmt.Errorf("failed to parse alt extensions: %w", err)
	}

	if !altExts.IsComplete() {
		return fmt.Errorf("certificate does not have complete alt extensions")
	}

	preTBS, err := cryptoutils.BuildPreTBSCertificate(cert)
	if err != nil {
		return fmt.Errorf("failed to build pre-TBS for verification: %w", err)
	}

	verifier, err := signature.LoadDefaultVerifier(altPublicKey)
	if err != nil {
		return fmt.Errorf("failed to load verifier: %w", err)
	}

	if err := verifier.VerifySignature(bytes.NewReader(altExts.AltSignatureValue), bytes.NewReader(preTBS)); err != nil {
		return fmt.Errorf("alternative signature verification failed: %w", err)
	}

	return nil
}

func createAltSignatureAlgorithm(altPubKey crypto.PublicKey) ([]byte, error) {
	oid, err := getAlgorithmOID(altPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm OID: %w", err)
	}

	alg := cryptoutils.AlternativeSignatureAlgorithm{
		Algorithm: oid,
	}

	return asn1.Marshal(alg)
}

func getAlgorithmOID(pubKey crypto.PublicKey) (asn1.ObjectIdentifier, error) {
	algDetails, err := signature.GetDefaultAlgorithmDetails(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get algorithm details: %w", err)
	}

	oid := algDetails.GetOID()
	if oid == nil {
		return nil, fmt.Errorf("no OID defined for algorithm: %v", algDetails.GetSignatureAlgorithm())
	}

	return oid, nil
}

// buildPreTBSCertificate creates a temporary certificate to extract the TBS bytes
// for the alternative signature (without the AltSignatureValue extension).
func buildPreTBSCertificate(template *x509.Certificate, parent *x509.Certificate, publicKey crypto.PublicKey,
	primarySigner crypto.Signer) ([]byte, error) {
	tempCertDER, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, primarySigner)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(tempCertDER)
	if err != nil {
		return nil, err
	}

	return cert.RawTBSCertificate, nil
}

// AltSignatureAlgorithmExtension returns the AltSignatureAlgorithm extension (OID 2.5.29.73)
// for inclusion in a pre-certificate so the CT log commits to the CA's alt algorithm.
func AltSignatureAlgorithmExtension(altPubKey crypto.PublicKey) (pkix.Extension, error) {
	value, err := createAltSignatureAlgorithm(altPubKey)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("failed to create AltSignatureAlgorithm: %w", err)
	}
	return pkix.Extension{Id: cryptoutils.OIDAlternativeSignatureAlgorithm, Value: value}, nil
}

// BuildMTCPrimaryCert issues a certificate whose signatureAlgorithm is
// OIDAlgMTCProof and whose signatureValue is the MTCProof produced by the batch
// signer. The TBSCertificate is built directly for the assigned leaf index:
// serialNumber = (logNumber<<48)|leafIndex per the MTC spec. When the signer
// uses the precertificate flow, a CT poison extension is added and the signer
// handles CT submission and SCT embedding automatically.
//
// Only valid for Fulcio-issued certs (no issuer/subject unique IDs in the TBS).
func BuildMTCPrimaryCert(template *x509.Certificate, parent *x509.Certificate, publicKey crypto.PublicKey, batchSigner signature.BatchSigner) ([]byte, error) {
	buildLeaf := func(logNumber uint16, leafIndex uint64) ([]byte, error) {
		serialNumber := new(big.Int).SetUint64((uint64(logNumber) << 48) | leafIndex)
		if batchSigner.UsesPrecert() {
			poison := pkix.Extension{Id: ca.OIDExtensionCTPoison, Critical: true, Value: asn1.NullBytes}
			return buildMTCTBSCertificate(template, parent, publicKey, serialNumber, []pkix.Extension{poison})
		}
		return buildMTCTBSCertificate(template, parent, publicKey, serialNumber, nil)
	}

	tbsDER, proofBytes, err := batchSigner.BatchSign(buildLeaf)
	if err != nil {
		return nil, fmt.Errorf("MTC batch signing: %w", err)
	}
	return assembleCert(tbsDER, mtccrypto.OIDAlgMTCProof, proofBytes)
}

// NewMTCCTBuildFinalLeaf returns a BuildFinalLeaf that submits MTC precerts to
// a CT log. It is called once per CA at startup and stored in MTCSignerConfig.
// certChain is the CA's issuing chain; its DER bytes are appended after the
// precert in the CT submission chain.
func NewMTCCTBuildFinalLeaf(ctClient ctl.CTLogClient, certChain []*x509.Certificate) signature.BuildFinalLeaf {
	return func(ctx context.Context, precertTBS []byte, precertProofBytes []byte) ([]byte, error) {
		precertDER, err := assembleCert(precertTBS, mtccrypto.OIDAlgMTCProof, precertProofBytes)
		if err != nil {
			return nil, fmt.Errorf("assembling precert: %w", err)
		}
		ctChain := make([]ct.ASN1Cert, 0, 1+len(certChain))
		ctChain = append(ctChain, ct.ASN1Cert{Data: precertDER})
		for _, c := range certChain {
			ctChain = append(ctChain, ct.ASN1Cert{Data: c.Raw})
		}
		scts, err := ctClient.AddPreChain(ctx, ctChain)
		if err != nil {
			return nil, fmt.Errorf("submitting precert to CT log: %w", err)
		}
		return buildFinalMTCTBS(precertTBS, scts)
	}
}

// buildFinalMTCTBS replaces the CT poison extension in a precert TBS with the
// SCT list extension, producing the final TBS. All other fields are preserved
// byte-for-byte from the precert.
func buildFinalMTCTBS(precertTBS []byte, scts []*ct.SignedCertificateTimestamp) ([]byte, error) {
	// Parse using RawValue fields so unmodified fields round-trip exactly.
	var tbs struct {
		Version            asn1.RawValue `asn1:"optional,explicit,tag:0"`
		SerialNumber       asn1.RawValue
		SignatureAlgorithm asn1.RawValue
		Issuer             asn1.RawValue
		Validity           asn1.RawValue
		Subject            asn1.RawValue
		PublicKey          asn1.RawValue
		Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
	}
	if _, err := asn1.Unmarshal(precertTBS, &tbs); err != nil {
		return nil, fmt.Errorf("parsing precert TBS: %w", err)
	}
	filtered := tbs.Extensions[:0]
	for _, ext := range tbs.Extensions {
		if !ext.Id.Equal(ca.OIDExtensionCTPoison) {
			filtered = append(filtered, ext)
		}
	}
	sctExt, err := buildMTCSCTListExtension(scts)
	if err != nil {
		return nil, err
	}
	tbs.Extensions = append(filtered, sctExt)
	finalTBS, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("marshalling final TBS: %w", err)
	}
	return finalTBS, nil
}

// assembleCert wraps a DER-encoded TBSCertificate with the given signature algorithm
// and signature bytes into a complete DER-encoded Certificate.
func assembleCert(tbsDER []byte, sigAlgOID asn1.ObjectIdentifier, sigBytes []byte) ([]byte, error) {
	type certificate struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	return asn1.Marshal(certificate{
		TBSCertificate:     asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: sigAlgOID},
		SignatureValue:     asn1.BitString{Bytes: sigBytes, BitLength: len(sigBytes) * 8},
	})
}
