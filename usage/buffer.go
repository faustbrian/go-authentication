// Package usage coalesces credential activity before a best-effort last-use
// write. It is not a durable audit log or an authorization decision.
package usage

import (
	"errors"
	"sync"
	"time"
)

// Observation associates a credential's last use with its application-specific
// write data. Data is shallow-copied and must remain immutable while buffered.
type Observation[T any] struct {
	At   time.Time
	Data T
}

// Buffer keeps the most recent use per stable credential ID. Methods are safe
// for concurrent callers. Do not copy a Buffer after construction. Keys must
// have reflexive equality and must never contain a bearer secret.
type Buffer[K comparable, T any] struct {
	mu      sync.Mutex
	maximum int
	pending map[K]Observation[T]
	dropped uint64
	stopped bool
}

// New requires a positive limit on distinct pending credentials. Detached
// batches do not consume pending capacity. The caller bounds in-flight writes.
func New[K comparable, T any](maximum int) (*Buffer[K, T], error) {
	if maximum <= 0 {
		return nil, errors.New("credential usage: expected positive capacity")
	}
	return &Buffer[K, T]{maximum: maximum, pending: make(map[K]Observation[T])}, nil
}

// Record retains the newer observation, keeping the previous data on ties.
// A new ID at capacity is dropped. After Stop, new observations are ignored.
// The caller owns validation, timestamp precision and key selection.
func (b *Buffer[K, T]) Record(id K, use Observation[T]) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.stopped {
		b.keep(id, use)
	}
}

func (b *Buffer[K, T]) keep(id K, use Observation[T]) {
	current, exists := b.pending[id]
	if exists && !use.At.After(current.At) {
		return
	}
	if !exists && len(b.pending) >= b.maximum {
		b.dropped++
		return
	}
	b.pending[id] = use
}

// Take transfers ownership of the current batch to the caller. Persistence
// runs outside the lock. Pass only unsuccessful observations back to Restore.
func (b *Buffer[K, T]) Take() map[K]Observation[T] {
	b.mu.Lock()
	defer b.mu.Unlock()
	batch := b.pending
	b.pending = make(map[K]Observation[T])
	return batch
}

// Restore merges a failed write, including during shutdown. As with Record,
// newer observations win and a full buffer rejects a missing ID.
func (b *Buffer[K, T]) Restore(id K, use Observation[T]) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keep(id, use)
}

// Stop permanently stops admission without discarding pending work. The
// caller must join writers before taking the final batch.
func (b *Buffer[K, T]) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
}

// Stats reports pending credentials and cumulative capacity rejections,
// including failed writes that could not be restored.
func (b *Buffer[K, T]) Stats() (pending int, dropped uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending), b.dropped
}
