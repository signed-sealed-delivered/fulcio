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
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// contextKey is a custom type for context keys to avoid collisions
type contextKey string

const (
	batchIDKey contextKey = "batch_id"
)

var (
	// ErrManagerClosed is returned when trying to submit to a closed manager
	ErrManagerClosed = errors.New("batch manager is closed")

	// ErrQueueFull is returned when the request channel is full
	ErrQueueFull = errors.New("request queue is full")
)

// BatchProcessor is the interface for processing a batch of requests.
type BatchProcessor interface {
	// ProcessBatch processes a batch of requests and delivers responses.
	ProcessBatch(ctx context.Context, requests []*BatchRequest) error
}

// BatchManager coordinates certificate request batching.
type BatchManager struct {
	config      *Config
	processor   BatchProcessor
	requestChan chan *BatchRequest
	ticker      *time.Ticker
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	closed      atomic.Bool
}

// NewBatchManager creates a new batch manager with the given config and processor.
func NewBatchManager(config *Config, processor BatchProcessor) (*BatchManager, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	if processor == nil {
		return nil, errors.New("processor cannot be nil")
	}

	ctx, cancel := context.WithCancel(context.Background())

	bm := &BatchManager{
		config:      config,
		processor:   processor,
		requestChan: make(chan *BatchRequest, config.MaxQueueSize),
		ticker:      time.NewTicker(config.BatchInterval),
		ctx:         ctx,
		cancel:      cancel,
		closed:      atomic.Bool{},
	}

	return bm, nil
}

// Start processing batches in the background.
// Call Stop() to gracefully shut down.
func (bm *BatchManager) Start() {
	bm.wg.Go(bm.run)
}

// Submit submits a request for batching.
func (bm *BatchManager) Submit(req *BatchRequest) error {
	if bm.closed.Load() {
		return ErrManagerClosed
	}

	select {
	case bm.requestChan <- req:
		return nil
	default:
		return ErrQueueFull
	}
}

// Stop gracefully shuts down the batch manager.
func (bm *BatchManager) Stop() error {
	if !bm.closed.CompareAndSwap(false, true) {
		return nil
	}

	bm.ticker.Stop()
	bm.cancel()

	close(bm.requestChan)

	done := make(chan struct{})
	go func() {
		bm.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-time.After(bm.config.GracefulShutdownTimeout):
		return fmt.Errorf("shutdown timeout after %v", bm.config.GracefulShutdownTimeout)
	}
}

// QueueLen returns the current number of requests waiting in the queue.
func (bm *BatchManager) QueueLen() int {
	return len(bm.requestChan)
}

// run is the main event loop that coordinates batch processing.
func (bm *BatchManager) run() {
	var pending []*BatchRequest

loop:
	for {
		select {
		case <-bm.ctx.Done():
			break loop

		case <-bm.ticker.C:
			if len(pending) > 0 {
				bm.processBatchAsync(bm.ctx, pending)
				pending = nil
			}

		case req, ok := <-bm.requestChan:
			if !ok {
				break loop
			}

			pending = append(pending, req)
			if len(pending) >= bm.config.BatchSizeThreshold {
				bm.processBatchAsync(bm.ctx, pending)
				pending = nil
			}
		}
	}

	if len(pending) > 0 {
		bm.processBatchAsync(context.Background(), pending)
	}
}

// processBatchAsync starts batch processing in a background goroutine.
func (bm *BatchManager) processBatchAsync(parentCtx context.Context, requests []*BatchRequest) {
	batch := make([]*BatchRequest, len(requests))
	copy(batch, requests)

	bm.wg.Go(func() {
		batchID := uuid.New().String()
		ctx := context.WithValue(parentCtx, batchIDKey, batchID)

		ctx, cancel := context.WithTimeout(ctx, bm.config.RequestTimeout)
		defer cancel()

		if err := bm.processor.ProcessBatch(ctx, batch); err != nil {
			for _, req := range batch {
				if req.ResponseChan != nil {
					req.ResponseChan <- &BatchResponse{
						Certificate: nil,
						Error:       fmt.Errorf("batch processing failed: %w", err),
					}
				}
			}
		}
	})
}
