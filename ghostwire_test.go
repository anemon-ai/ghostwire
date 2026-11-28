// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"sync"
	"testing"
)

func TestParseTarget(t *testing.T) {
	good := []struct {
		in   string
		ip   string
		port int
	}{
		{"192.0.2.10;443", "192.0.2.10", 443},
		{" 192.0.2.10;80 \r", "192.0.2.10", 80},
		{"192.0.2.10:8443", "192.0.2.10", 8443},
		{"2001:db8::1;22", "2001:db8::1", 22},
		{"[2001:db8::1]:22", "2001:db8::1", 22},
	}
	for _, g := range good {
		ip, port, _, err := parseTarget(g.in)
		if err != nil || ip != g.ip || port != g.port {
			t.Errorf("parseTarget(%q) = %q, %d, %v; want %q, %d", g.in, ip, port, err, g.ip, g.port)
		}
	}
	for _, bad := range []string{"", "192.0.2.10", "192.0.2.10;", "192.0.2.10;0", "192.0.2.10;70000",
		"host.example;80", "2001:db8::1:22", "192.0.2.10;eighty", "garbage"} {
		if _, _, _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) accepted, want an error", bad)
		}
	}
}

func TestConvertSkipsBadLines(t *testing.T) {
	before := summaryLZR.InputErrors
	if p := convertFromInputListToPacket("not a target"); p != nil {
		t.Fatal("malformed line produced a packet")
	}
	if p := convertFromZMapToPacket("{not json"); p != nil {
		t.Fatal("malformed ZMap record produced a packet")
	}
	if got := summaryLZR.InputErrors - before; got != 2 {
		t.Fatalf("InputErrors grew by %d, want 2", got)
	}
}

func TestQueueSize(t *testing.T) {
	oldRate, oldQ := *rate, *queueSize
	defer func() { *rate, *queueSize = oldRate, oldQ }()
	for _, c := range []struct{ rate, q, want int }{
		{1, 0, 1 << 20},
		{10000, 0, 2560000},
		{1000000, 0, 1 << 24},
		{1, 5000, 5000},
	} {
		*rate, *queueSize = c.rate, c.q
		if got := QueueSize(); got != c.want {
			t.Errorf("rate %d queue %d: QueueSize() = %d, want %d", c.rate, c.q, got, c.want)
		}
	}
}

// TestStateConcurrent exercises the state map from many goroutines; run with
// -race it fails on any unguarded access.
func TestStateConcurrent(t *testing.T) {
	m := NewpState()
	p := &packet_metadata{Saddr: "192.0.2.1", Sport: 443, ExpectedRToLZR: ACK}
	m.update(p)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				q := p.clone()
				q.Counter = j
				m.update(q)
				m.incHandshake(q)
				m.updateAck(q)
				_ = m.getHandshake(q)
				_, _ = m.find(q)
				_ = m.verifyScanningIP(q)
			}
		}(i)
	}
	wg.Wait()
	if got := m.getHandshake(p); got != 16*200 {
		t.Fatalf("handshake counter = %d, want %d (lost updates)", got, 16*200)
	}
	ack := false
	m.view(constructKey(p), func(ps *packet_state) { ack = ps.Ack })
	if !ack {
		t.Fatal("ack flag lost")
	}
	out := m.remove(p.clone())
	if !out.ACKed || m.metaContains(p) {
		t.Fatal("remove did not carry ACKed or did not delete")
	}
}

// TestStoredPacketIsACopy: changing a packet after storing it must not change
// the stored state.
func TestStoredPacketIsACopy(t *testing.T) {
	m := NewpState()
	p := &packet_metadata{Saddr: "192.0.2.2", Sport: 80, ExpectedRToLZR: ACK}
	m.update(p)
	p.ExpectedRToLZR = DATA
	got, ok := m.find(p)
	if !ok || got.ExpectedRToLZR != ACK {
		t.Fatalf("stored state followed the caller's packet: %+v", got)
	}
}

func TestWorkersRouteByConnection(t *testing.T) {
	w := NewWorkers(8, 1<<20)
	a := &packet_metadata{Saddr: "192.0.2.3", Sport: 443}
	b := a.clone()
	b.Seqnum, b.Data = 99, "x" // same connection, different packet
	if w.of(a) != w.of(b) {
		t.Fatal("two packets of one connection routed to different workers")
	}
	seen := map[chan event]bool{}
	for port := 1; port <= 200; port++ {
		seen[w.of(&packet_metadata{Saddr: "192.0.2.3", Sport: port})] = true
	}
	if len(seen) < 4 {
		t.Fatalf("200 connections used only %d of 8 workers", len(seen))
	}
}

func TestEmitDrained(t *testing.T) {
	q := make(chan *packet_metadata, 4)
	p := &packet_metadata{Saddr: "192.0.2.4", Sport: 22, ACKed: false}
	emit(q, p)
	p.ACKed = true // must not reach the queued copy
	if Drained() {
		t.Fatal("Drained before the record was written")
	}
	got := <-q
	if got.ACKed {
		t.Fatal("writer saw a change made after emit")
	}
	written.Add(1)
	if !Drained() {
		t.Fatal("not Drained after the record was written")
	}
}
