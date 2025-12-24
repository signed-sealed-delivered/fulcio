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

package batching

import (
	"crypto"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/identity"
)

// BatchRequest represents a single certificate request waiting to be batched.
type BatchRequest struct {
	// Principal contains the OIDC identity information (subject, issuer, claims)
	Principal identity.Principal

	// PublicKey is the user's public key to be certified
	PublicKey crypto.PublicKey

	// ResponseChan delivers the final MTCCertificate or error back to the waiting client
	ResponseChan chan *BatchResponse
}

// BatchResponse contains either a successful MTCCertificate or an error.
type BatchResponse struct {
	// Certificate is the generated MTC certificate with proof material
	Certificate *protobuf.MTCCertificate

	// Error contains any error that occurred during batch processing
	Error error
}

// RekorEntry contains all data from a Rekor log entry.
type RekorEntry struct {
	// InclusionProof is the Merkle inclusion proof
	InclusionProof *protobuf.InclusionProof

	// IntegratedTime is the Unix timestamp when the entry was added to Rekor
	IntegratedTime int64
}
