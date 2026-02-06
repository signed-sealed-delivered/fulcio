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

// Package hybrid implements ITU-T X.509 (2019) hybrid certificates that contain
// both classical (ECDSA) and alternative (ML-DSA) signatures.
package hybrid

import (
	"encoding/asn1"
)

// ITU-T X.509 (2019) hybrid certificate extension OIDs.
// These extensions enable backward-compatible alternative signatures in X.509 certificates.
var (
	// OIDSubjectAltPublicKeyInfo (2.5.29.72) contains the CA's alternative public key.
	// This is a non-critical extension containing a SubjectPublicKeyInfo structure
	// with the CA's ML-DSA public key.
	OIDSubjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}

	// OIDAlternativeSignatureAlgorithm (2.5.29.73) identifies the alternative
	// signature algorithm used for the alternative signature.
	// This is a non-critical extension containing an AlgorithmIdentifier.
	OIDAlternativeSignatureAlgorithm = asn1.ObjectIdentifier{2, 5, 29, 73}

	// OIDAlternativeSignatureValue (2.5.29.74) contains the alternative signature
	// over the pre-TBS certificate (certificate without this extension).
	// This is a non-critical extension containing a BIT STRING.
	OIDAlternativeSignatureValue = asn1.ObjectIdentifier{2, 5, 29, 74}
)
