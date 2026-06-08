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
	"fmt"
	"time"
)

// Config holds all configuration for the MTC batching system.
type Config struct {
	// BatchInterval is the maximum time to wait before processing a batch.
	// Default: 2 seconds
	BatchInterval time.Duration

	// BatchSizeThreshold is the number of requests that triggers immediate batch processing.
	// Default: 2500
	BatchSizeThreshold int

	// MaxQueueSize is the maximum number of requests that can be queued.
	// Default: 10000 (4x the batch size threshold)
	MaxQueueSize int

	// RequestTimeout is the maximum time a request can stay in the queue.
	// Default: 30 seconds
	RequestTimeout time.Duration

	// MaxLeafBytes is the maximum number of bytes the canonical JSON body of a
	// single transparency log entry may occupy after encoding. Batches of TBS entries
	// are split into sub-batches before upload so that each sub-batch's canonical
	// JSON body stays within this limit. The 65535-byte ceiling matches the
	// maximum supported by both rekor-tiles and Trillian; the default leaves
	// ~5 KB of headroom for fixed per-entry overhead (subtree sigs, hashes).
	// Default: 60000
	MaxLeafBytes int

	// GracefulShutdownTimeout is how long to wait for pending batches during shutdown.
	GracefulShutdownTimeout time.Duration

	// CleanupInterval is how often to clean up completed/failed requests from tracking.
	CleanupInterval time.Duration

	// CleanupTTL is how long to keep completed/failed requests before cleanup.
	CleanupTTL time.Duration
}

// NewConfig returns a new configuration with recommended defaults.
func NewConfig() *Config {
	return &Config{
		BatchInterval:           2 * time.Second,
		BatchSizeThreshold:      2500,
		MaxQueueSize:            10000,
		RequestTimeout:          30 * time.Second,
		MaxLeafBytes:            60000,
		GracefulShutdownTimeout: 30 * time.Second,
		CleanupInterval:         1 * time.Minute,
		CleanupTTL:              5 * time.Minute,
	}
}

// WithBatchInterval sets the timer trigger interval.
func (c *Config) WithBatchInterval(d time.Duration) *Config {
	c.BatchInterval = d
	return c
}

// WithBatchSizeThreshold sets the count trigger threshold.
func (c *Config) WithBatchSizeThreshold(n int) *Config {
	c.BatchSizeThreshold = n
	return c
}

// WithMaxQueueSize sets the maximum queue size.
func (c *Config) WithMaxQueueSize(n int) *Config {
	c.MaxQueueSize = n
	return c
}

// WithRequestTimeout sets the per-request timeout.
func (c *Config) WithRequestTimeout(d time.Duration) *Config {
	c.RequestTimeout = d
	return c
}

// WithMaxLeafBytes sets the maximum canonical JSON size in bytes for a single
// transparency log entry.
func (c *Config) WithMaxLeafBytes(n int) *Config {
	c.MaxLeafBytes = n
	return c
}

// WithGracefulShutdownTimeout sets the shutdown timeout.
func (c *Config) WithGracefulShutdownTimeout(d time.Duration) *Config {
	c.GracefulShutdownTimeout = d
	return c
}

// WithCleanupInterval sets how often to clean up old requests.
func (c *Config) WithCleanupInterval(d time.Duration) *Config {
	c.CleanupInterval = d
	return c
}

// WithCleanupTTL sets how long to keep completed requests.
func (c *Config) WithCleanupTTL(d time.Duration) *Config {
	c.CleanupTTL = d
	return c
}

// Validate checks that the configuration is valid and returns an error if not.
func (c *Config) Validate() error {
	if c.BatchInterval <= 0 {
		return fmt.Errorf("BatchInterval must be positive, got %v", c.BatchInterval)
	}
	if c.BatchInterval > 1*time.Minute {
		return fmt.Errorf("BatchInterval too large (>1 minute), got %v", c.BatchInterval)
	}

	if c.BatchSizeThreshold <= 0 {
		return fmt.Errorf("BatchSizeThreshold must be positive, got %d", c.BatchSizeThreshold)
	}
	if c.BatchSizeThreshold > 10000 {
		return fmt.Errorf("BatchSizeThreshold too large (>10000), got %d", c.BatchSizeThreshold)
	}

	if c.MaxQueueSize <= 0 {
		return fmt.Errorf("MaxQueueSize must be positive, got %d", c.MaxQueueSize)
	}
	if c.MaxQueueSize < c.BatchSizeThreshold {
		return fmt.Errorf("MaxQueueSize (%d) must be >= BatchSizeThreshold (%d)", c.MaxQueueSize, c.BatchSizeThreshold)
	}

	if c.MaxLeafBytes <= 0 {
		return fmt.Errorf("MaxLeafBytes must be positive, got %d", c.MaxLeafBytes)
	}
	if c.MaxLeafBytes > 65535 {
		return fmt.Errorf("MaxLeafBytes must be <= 65535 (transparency log leaf size limit), got %d", c.MaxLeafBytes)
	}

	if c.RequestTimeout <= 0 {
		return fmt.Errorf("RequestTimeout must be positive, got %v", c.RequestTimeout)
	}
	if c.RequestTimeout < c.BatchInterval {
		return fmt.Errorf("RequestTimeout (%v) should be >= BatchInterval (%v)", c.RequestTimeout, c.BatchInterval)
	}

	if c.GracefulShutdownTimeout <= 0 {
		return fmt.Errorf("GracefulShutdownTimeout must be positive, got %v", c.GracefulShutdownTimeout)
	}

	if c.CleanupInterval <= 0 {
		return fmt.Errorf("CleanupInterval must be positive, got %v", c.CleanupInterval)
	}

	if c.CleanupTTL <= 0 {
		return fmt.Errorf("CleanupTTL must be positive, got %v", c.CleanupTTL)
	}
	if c.CleanupTTL < c.CleanupInterval {
		return fmt.Errorf("CleanupTTL (%v) should be >= CleanupInterval (%v)", c.CleanupTTL, c.CleanupInterval)
	}

	return nil
}
