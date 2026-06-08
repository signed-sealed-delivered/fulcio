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

package rhbatching

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	rhmtcv1 "github.com/sigstore/protobuf-specs/gen/pb-go/rh/mtc/v1"
	"github.com/sigstore/sigstore-go/pkg/rhmtc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeEntry(subject string) *rhmtcv1.TBSCertificateLogEntry {
	return &rhmtcv1.TBSCertificateLogEntry{
		Subject:    subject,
		PubKeyHash: make([]byte, 32),
	}
}

func TestSplitIntoSubBatches_SingleEntry(t *testing.T) {
	entries := []*rhmtcv1.TBSCertificateLogEntry{makeEntry("a@example.com")}
	groups, err := splitIntoSubBatches(entries, 60000)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, []int{0}, groups[0])
}

func TestSplitIntoSubBatches_Empty(t *testing.T) {
	groups, err := splitIntoSubBatches(nil, 60000)
	require.NoError(t, err)
	assert.Empty(t, groups)
}

func TestSplitIntoSubBatches_AllFitInBudget(t *testing.T) {
	entries := []*rhmtcv1.TBSCertificateLogEntry{
		makeEntry("a@example.com"),
		makeEntry("b@example.com"),
		makeEntry("c@example.com"),
	}
	groups, err := splitIntoSubBatches(entries, 60000)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, []int{0, 1, 2}, groups[0])
}

func TestSplitIntoSubBatches_SplitsOnBudget(t *testing.T) {
	// Budget fits exactly one entry but not two.
	entry := makeEntry(strings.Repeat("x", 10))
	entrySize, err := rhmtc.SerializedSize(entry)
	require.NoError(t, err)
	budget := entrySize + entrySize/2

	entries := []*rhmtcv1.TBSCertificateLogEntry{entry, entry, entry}
	groups, err := splitIntoSubBatches(entries, budget)
	require.NoError(t, err)
	assert.Len(t, groups, 3)
	assert.Equal(t, []int{0}, groups[0])
	assert.Equal(t, []int{1}, groups[1])
	assert.Equal(t, []int{2}, groups[2])
}

func TestSplitIntoSubBatches_OversizedSingleEntry(t *testing.T) {
	// An entry whose serialized size exceeds the budget still gets its own group.
	entry := makeEntry(strings.Repeat("x", 10000))
	entries := []*rhmtcv1.TBSCertificateLogEntry{entry}

	groups, err := splitIntoSubBatches(entries, 1)
	require.NoError(t, err)
	assert.Len(t, groups, 1)
	assert.Equal(t, []int{0}, groups[0])
}

func TestSplitIntoSubBatches_TwoBudgetGroups(t *testing.T) {
	// Budget fits exactly two entries but not three.
	entry := makeEntry(strings.Repeat("x", 10))
	entrySize, err := rhmtc.SerializedSize(entry)
	require.NoError(t, err)
	budget := entrySize*2 + entrySize/2

	entries := []*rhmtcv1.TBSCertificateLogEntry{entry, entry, entry, entry}
	groups, err := splitIntoSubBatches(entries, budget)
	require.NoError(t, err)
	assert.Len(t, groups, 2)
	assert.Equal(t, []int{0, 1}, groups[0])
	assert.Equal(t, []int{2, 3}, groups[1])
}

func TestNewDefaultBatchProcessor_InvalidBudget(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, err := NewSubtreeSigner(key)
	require.NoError(t, err)

	mc := NewMockMonitoringClient()
	cc := NewMockCommitmentClient()

	_, err = NewDefaultBatchProcessor(mc, cc, []SubtreeSigner{signer}, 0)
	assert.ErrorContains(t, err, "tileByteBudget")

	_, err = NewDefaultBatchProcessor(mc, cc, []SubtreeSigner{signer}, 65536)
	assert.ErrorContains(t, err, "tileByteBudget")
}

func TestNewDefaultBatchProcessor_ValidBudget(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, err := NewSubtreeSigner(key)
	require.NoError(t, err)

	mc := NewMockMonitoringClient()
	cc := NewMockCommitmentClient()

	p, err := NewDefaultBatchProcessor(mc, cc, []SubtreeSigner{signer}, 60000)
	require.NoError(t, err)
	assert.NotNil(t, p)
}
