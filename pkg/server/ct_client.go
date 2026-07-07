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

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	ct "github.com/google/certificate-transparency-go"
	ctclient "github.com/google/certificate-transparency-go/client"
	ctls "github.com/google/certificate-transparency-go/tls"
	"github.com/sigstore/fulcio/pkg/ctl"
)

// multiSCTLogClient wraps a CT log client, delegating AddChain to the standard
// library LogClient and making a raw HTTP call for AddPreChain to capture any
// additional SCTs (e.g. from an ML-DSA secondary signer).
type multiSCTLogClient struct {
	inner      *ctclient.LogClient
	httpClient *http.Client
	baseURL    string
}

// NewMultiSCTLogClient creates a CTLogClient that parses additional_scts from
// add-pre-chain responses alongside the primary SCT.
func NewMultiSCTLogClient(inner *ctclient.LogClient, httpClient *http.Client, baseURL string) ctl.CTLogClient {
	return &multiSCTLogClient{
		inner:      inner,
		httpClient: httpClient,
		baseURL:    baseURL,
	}
}

func (c *multiSCTLogClient) AddChain(ctx context.Context, chain []ct.ASN1Cert) (*ct.SignedCertificateTimestamp, error) {
	return c.inner.AddChain(ctx, chain)
}

// addPreChainResponseExt mirrors the ctlog-tiles extended response.
type addPreChainResponseExt struct {
	ct.AddChainResponse
	AdditionalSCTs []ct.AddChainResponse `json:"additional_scts,omitempty"`
}

func (c *multiSCTLogClient) AddPreChain(ctx context.Context, chain []ct.ASN1Cert) ([]*ct.SignedCertificateTimestamp, error) {
	reqBody := ct.AddChainRequest{}
	for _, link := range chain {
		reqBody.Chain = append(reqBody.Chain, link.Data)
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshaling add-pre-chain request: %w", err)
	}

	url := c.baseURL + "/ct/v1/add-pre-chain"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("creating add-pre-chain request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("add-pre-chain request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("add-pre-chain: status %d: %s", resp.StatusCode, body)
	}

	var ext addPreChainResponseExt
	if err := json.NewDecoder(resp.Body).Decode(&ext); err != nil {
		return nil, fmt.Errorf("decoding add-pre-chain response: %w", err)
	}

	primary, err := addChainResponseToSCT(ext.AddChainResponse)
	if err != nil {
		return nil, fmt.Errorf("parsing primary SCT: %w", err)
	}
	scts := []*ct.SignedCertificateTimestamp{primary}

	for i, addlResp := range ext.AdditionalSCTs {
		addl, err := addChainResponseToSCT(addlResp)
		if err != nil {
			return nil, fmt.Errorf("parsing additional_scts[%d]: %w", i, err)
		}
		scts = append(scts, addl)
	}

	return scts, nil
}

// addChainResponseToSCT converts a ct.AddChainResponse (JSON-decoded) to a
// *ct.SignedCertificateTimestamp suitable for embedding in a certificate.
func addChainResponseToSCT(resp ct.AddChainResponse) (*ct.SignedCertificateTimestamp, error) {
	var sct ct.SignedCertificateTimestamp
	sct.SCTVersion = ct.Version(resp.SCTVersion)
	if len(resp.ID) != 32 {
		return nil, fmt.Errorf("SCT log ID must be 32 bytes, got %d", len(resp.ID))
	}
	copy(sct.LogID.KeyID[:], resp.ID)
	sct.Timestamp = resp.Timestamp

	var ds ct.DigitallySigned
	if rest, err := ctls.Unmarshal(resp.Signature, &ds); err != nil {
		return nil, fmt.Errorf("unmarshaling DigitallySigned: %w", err)
	} else if len(rest) > 0 {
		return nil, fmt.Errorf("trailing %d bytes after DigitallySigned", len(rest))
	}
	sct.Signature = ds

	exts, err := base64.StdEncoding.DecodeString(resp.Extensions)
	if err != nil {
		return nil, fmt.Errorf("decoding Extensions: %w", err)
	}
	sct.Extensions = ct.CTExtensions(exts)

	return &sct, nil
}
