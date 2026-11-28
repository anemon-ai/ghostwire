// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import "sync"

// FIFO is an unbounded first-in first-out queue of packets: Push never blocks
// and memory follows what is pending (the backing slice grows on demand and is
// released when the queue drains). Used for the timer queues and the output,
// so a worker never waits on them and no queue cycle can block.
type FIFO struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []*packet_metadata
	head   int
	closed bool
}

func NewFIFO() *FIFO {
	q := &FIFO{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Push appends p.
func (q *FIFO) Push(p *packet_metadata) {
	q.mu.Lock()
	q.items = append(q.items, p)
	q.mu.Unlock()
	q.cond.Signal()
}

// Pop removes and returns the oldest packet, waiting while the queue is empty;
// ok is false once the queue is closed and empty.
func (q *FIFO) Pop() (p *packet_metadata, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.head == len(q.items) && !q.closed {
		q.cond.Wait()
	}
	if q.head == len(q.items) {
		return nil, false
	}
	p = q.items[q.head]
	q.items[q.head] = nil
	q.head++
	switch {
	case q.head == len(q.items):
		// drained: drop the backing array unless it is small
		if cap(q.items) > 1024 {
			q.items = nil
		} else {
			q.items = q.items[:0]
		}
		q.head = 0
	case q.head > 4096 && q.head > len(q.items)/2:
		// mostly consumed: compact
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items = q.items[:n]
		q.head = 0
	}
	return p, true
}

// Len returns the number of pending packets.
func (q *FIFO) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) - q.head
}

// Close wakes the waiting consumers; Pop returns ok false once empty.
func (q *FIFO) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}
