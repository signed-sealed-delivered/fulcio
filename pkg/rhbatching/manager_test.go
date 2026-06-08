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
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockProcessor records batches for testing
type mockProcessor struct {
	mu               sync.Mutex
	processedBatches [][]*BatchRequest
	processDelay     time.Duration
	processError     error
}

func (m *mockProcessor) ProcessBatch(ctx context.Context, requests []*BatchRequest) error {
	m.mu.Lock()
	m.processedBatches = append(m.processedBatches, requests)
	m.mu.Unlock()

	if m.processDelay > 0 {
		time.Sleep(m.processDelay)
	}

	if m.processError != nil {
		return m.processError
	}

	// Deliver success to all requests
	for _, req := range requests {
		if req.ResponseChan != nil {
			req.ResponseChan <- &BatchResponse{
				Certificate: &protobuf.RhMtcCertificate{},
				Error:       nil,
			}
		}
	}

	return nil
}

func (m *mockProcessor) getBatchCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.processedBatches)
}

func (m *mockProcessor) getLastBatchSize() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.processedBatches) == 0 {
		return 0
	}
	return len(m.processedBatches[len(m.processedBatches)-1])
}

func TestBatchManagerTimerTrigger(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(100 * time.Millisecond).
		WithBatchSizeThreshold(1000)

	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	defer func() {
		require.NoError(t, manager.Stop())
	}()

	// Submit a few requests (less than threshold)
	for i := 0; i < 5; i++ {
		req := &BatchRequest{
			ResponseChan: make(chan *BatchResponse, 1),
		}
		require.NoError(t, manager.Submit(req))
	}

	// Wait for timer to fire
	time.Sleep(150 * time.Millisecond)

	assert.Equal(t, 1, processor.getBatchCount())
	assert.Equal(t, 5, processor.getLastBatchSize())
}

func TestBatchManagerThresholdTrigger(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(10 * time.Second).
		WithBatchSizeThreshold(10)

	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	defer func() {
		require.NoError(t, manager.Stop())
	}()

	// Submit exactly threshold number of requests
	for i := 0; i < 10; i++ {
		req := &BatchRequest{
			ResponseChan: make(chan *BatchResponse, 1),
		}
		require.NoError(t, manager.Submit(req))
	}

	// Wait for batch to process
	time.Sleep(100 * time.Millisecond)

	assert.Equal(t, 1, processor.getBatchCount())
	assert.Equal(t, 10, processor.getLastBatchSize())
}

func TestBatchManagerConcurrentSubmit(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(200 * time.Millisecond).
		WithBatchSizeThreshold(100).
		WithMaxQueueSize(500)

	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	defer func() {
		require.NoError(t, manager.Stop())
	}()

	// Submit 100 requests concurrently
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := &BatchRequest{
				ResponseChan: make(chan *BatchResponse, 1),
			}
			err := manager.Submit(req)
			assert.NoError(t, err)
		}(i)
	}

	wg.Wait()

	// Wait for timer to fire
	time.Sleep(300 * time.Millisecond)

	assert.Equal(t, 1, processor.getBatchCount())
	assert.Equal(t, 100, processor.getLastBatchSize())
}

func TestBatchManagerQueueFull(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(10 * time.Second).
		WithBatchSizeThreshold(5).
		WithMaxQueueSize(10)

	processor := &mockProcessor{
		processDelay: 1 * time.Second,
	}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	defer func() {
		require.NoError(t, manager.Stop())
	}()

	for i := 0; i < 10; i++ {
		req := &BatchRequest{
			ResponseChan: make(chan *BatchResponse, 1),
		}
		require.NoError(t, manager.Submit(req))
	}

	// Next submit should fail (queue full)
	req := &BatchRequest{
		ResponseChan: make(chan *BatchResponse, 1),
	}
	err = manager.Submit(req)
	assert.ErrorIs(t, err, ErrQueueFull)
}

func TestBatchManagerGracefulShutdown(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(5 * time.Second).
		WithBatchSizeThreshold(1000).
		WithGracefulShutdownTimeout(3 * time.Second)

	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()

	responseChan := make(chan *BatchResponse, 5)
	for i := 0; i < 5; i++ {
		req := &BatchRequest{
			ResponseChan: responseChan,
		}
		require.NoError(t, manager.Submit(req))
	}

	time.Sleep(50 * time.Millisecond)

	require.NoError(t, manager.Stop())

	received := 0
	timeout := time.After(2 * time.Second)
	for received < 5 {
		select {
		case resp := <-responseChan:
			require.NoError(t, resp.Error)
			received++
		case <-timeout:
			t.Fatalf("timeout waiting for responses, received %d/5", received)
		}
	}

	assert.Equal(t, 1, processor.getBatchCount())
	assert.Equal(t, 5, processor.getLastBatchSize())
}

func TestBatchManagerClosedManager(t *testing.T) {
	config := NewConfig()
	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	require.NoError(t, manager.Stop())

	// Submit after stop should fail
	req := &BatchRequest{
		ResponseChan: make(chan *BatchResponse, 1),
	}
	err = manager.Submit(req)
	assert.ErrorIs(t, err, ErrManagerClosed)
}

func TestBatchManagerMultipleBatches(t *testing.T) {
	config := NewConfig().
		WithBatchInterval(100 * time.Millisecond).
		WithBatchSizeThreshold(10)

	processor := &mockProcessor{}
	manager, err := NewBatchManager(config, processor)
	require.NoError(t, err)

	manager.Start()
	defer func() {
		require.NoError(t, manager.Stop())
	}()

	// Submit 25 requests in 3 batches (10 + 10 + 5)
	for i := 0; i < 25; i++ {
		req := &BatchRequest{
			ResponseChan: make(chan *BatchResponse, 1),
		}
		require.NoError(t, manager.Submit(req))

		if i == 9 || i == 19 {
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Wait for timer to process last batch
	time.Sleep(200 * time.Millisecond)

	// Should have processed 3 batches
	assert.Equal(t, 3, processor.getBatchCount())
}

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name:    "valid config",
			config:  NewConfig(),
			wantErr: false,
		},
		{
			name: "negative batch interval",
			config: NewConfig().
				WithBatchInterval(-1 * time.Second),
			wantErr: true,
		},
		{
			name: "batch interval too large",
			config: NewConfig().
				WithBatchInterval(2 * time.Minute),
			wantErr: true,
		},
		{
			name: "negative batch size",
			config: NewConfig().
				WithBatchSizeThreshold(-1),
			wantErr: true,
		},
		{
			name: "batch size too large",
			config: NewConfig().
				WithBatchSizeThreshold(20000),
			wantErr: true,
		},
		{
			name: "max queue size less than threshold",
			config: NewConfig().
				WithBatchSizeThreshold(1000).
				WithMaxQueueSize(500),
			wantErr: true,
		},
		{
			name: "request timeout less than interval",
			config: NewConfig().
				WithBatchInterval(5 * time.Second).
				WithRequestTimeout(2 * time.Second),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
