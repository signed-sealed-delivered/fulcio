//go:build pq_circl || pq_openssl

//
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

package rhbatching

import (
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// init sets up the PQC-aware key marshaller when built with pq_circl or pq_openssl tags.
// This wraps the current marshaller (which may include legacy format support) with
// PQ algorithm support for ML-DSA keys.
func init() {
	currentMarshaller := cryptoutils.GetKeyMarshaller()
	pqcMarshaller := pqcrypto.NewPQCKeyMarshaller(currentMarshaller)
	cryptoutils.SetKeyMarshaller(pqcMarshaller)
}
