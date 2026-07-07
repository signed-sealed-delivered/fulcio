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

// gen_dual_key_ca generates a self-signed dual-key CA certificate containing
// both a primary signature and an ITU-T X.509 (2019) clause 7.2.2 alternative
// signature. The output cert is suitable for use with --fileca-cert when
// --fileca-alt-key is also configured.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/sigstore/fulcio/pkg/ca/hybrid"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

func main() {
	primaryKeyPath := flag.String("primary-key", "", "Path to primary CA private key (PEM)")
	altKeyPath := flag.String("alt-key", "", "Path to alternative CA private key (PEM)")
	outPath := flag.String("out", "", "Output path for the dual-key CA certificate (PEM)")
	subject := flag.String("subject", "CN=E2E Test CA,O=Sigstore,C=US", "Certificate subject (DN string)")
	days := flag.Int("days", 365, "Certificate validity in days")
	flag.Parse()

	if *primaryKeyPath == "" || *altKeyPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: gen_dual_key_ca -primary-key=<path> -alt-key=<path> -out=<path>")
		os.Exit(1)
	}

	primaryPEM, err := os.ReadFile(*primaryKeyPath)
	if err != nil {
		fatal("reading primary key: %v", err)
	}
	primaryKey, err := cryptoutils.UnmarshalPEMToPrivateKey(primaryPEM, cryptoutils.StaticPasswordFunc(nil))
	if err != nil {
		fatal("parsing primary key: %v", err)
	}
	primarySigner, ok := primaryKey.(crypto.Signer)
	if !ok {
		fatal("primary key does not implement crypto.Signer")
	}

	altPEM, err := os.ReadFile(*altKeyPath)
	if err != nil {
		fatal("reading alt key: %v", err)
	}
	altKey, err := cryptoutils.UnmarshalPEMToPrivateKey(altPEM, cryptoutils.StaticPasswordFunc(nil))
	if err != nil {
		fatal("parsing alt key: %v", err)
	}
	altSigner, err := signature.LoadDefaultSigner(altKey.(crypto.Signer))
	if err != nil {
		fatal("loading alt signer: %v", err)
	}
	altPub, err := altSigner.PublicKey()
	if err != nil {
		fatal("getting alt public key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		fatal("generating serial: %v", err)
	}

	name, err := parseDN(*subject)
	if err != nil {
		fatal("parsing subject: %v", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               name,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(*days) * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	certDER, err := hybrid.CreateHybridCertificate(
		template, template,
		primarySigner.Public(), altPub,
		primarySigner, altSigner,
	)
	if err != nil {
		fatal("creating dual-key certificate: %v", err)
	}

	f, err := os.Create(*outPath)
	if err != nil {
		fatal("creating output file: %v", err)
	}
	defer f.Close()

	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		fatal("writing PEM: %v", err)
	}

	fmt.Fprintf(os.Stderr, "wrote dual-key CA certificate to %s\n", *outPath)
}

func parseDN(s string) (pkix.Name, error) {
	// Accept simple "CN=...,O=...,C=..." format.
	var name pkix.Name
	parts := splitDN(s)
	for _, part := range parts {
		k, v, ok := splitKV(part)
		if !ok {
			return name, fmt.Errorf("invalid DN component: %q", part)
		}
		switch k {
		case "CN":
			name.CommonName = v
		case "O":
			name.Organization = append(name.Organization, v)
		case "C":
			name.Country = append(name.Country, v)
		case "OU":
			name.OrganizationalUnit = append(name.OrganizationalUnit, v)
		}
	}
	return name, nil
}

func splitDN(s string) []string {
	var parts []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			parts = append(parts, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		parts = append(parts, cur)
	}
	return parts
}

func splitKV(s string) (k, v string, ok bool) {
	for i, c := range s {
		if c == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
