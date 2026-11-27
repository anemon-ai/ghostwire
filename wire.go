// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"math/rand/v2"
	"sync"

	"github.com/gopacket/gopacket/layers"
)

// clientWindow is the receive window Ghostwire advertises, as a common client
// stack does (LZR echoed the server's own window back).
const clientWindow = 64240

// randomISN returns a random 32-bit initial sequence number (LZR used the
// clock modulo 65535: always below 65,535 and predictable).
func randomISN() int { return int(rand.Uint32()) }

// randomIPID returns a random IPv4 identification (LZR sent 0).
func randomIPID() uint16 { return uint16(rand.Uint32()) }

// synOptions are the TCP options of Ghostwire's SYNs: MSS and SACK permitted,
// as most client stacks send (LZR's SYNs had none). Window scaling and
// timestamps are left out on purpose: scaling would shrink the first reply
// segment when the server does not scale, and timestamps would have to be
// carried on every later segment.
func synOptions() []layers.TCPOption {
	mss := uint16(1460)
	if IPv6Enabled() {
		mss = 1440
	}
	return []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{byte(mss >> 8), byte(mss)}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2},
	}
}

// Host-level ACKing-firewall test: the filter probes go out once per host per
// run, and their answers count for every port of that host (LZR sent them for
// every port whose first handshake failed).
var (
	hafMu    sync.Mutex
	hafHosts = map[string]*hafHost{}
)

type hafHost struct {
	resp int // filter probes that got a SYN-ACK
}

// hafStart reports whether the caller is the first to test this host, and
// marks it tested.
func hafStart(ip string) bool {
	hafMu.Lock()
	defer hafMu.Unlock()
	if _, ok := hafHosts[ip]; ok {
		return false
	}
	hafHosts[ip] = &hafHost{}
	return true
}

func hafResponse(ip string) {
	hafMu.Lock()
	if h, ok := hafHosts[ip]; ok {
		h.resp++
	}
	hafMu.Unlock()
}

func hafResponses(ip string) int {
	hafMu.Lock()
	defer hafMu.Unlock()
	if h, ok := hafHosts[ip]; ok {
		return h.resp
	}
	return 0
}

// Zero-window SYN-ACKs: a SYN-cookie or DDoS front end answers with a zero
// window until the real server is connected, then opens it; a tarpit or
// middlebox never does. Per host and run: once a host's window has opened,
// or never opened, its other ports skip the test.
const (
	zwUnknown int8 = iota
	zwOpens
	zwNeverOpens
)

var (
	zwMu    sync.Mutex
	zwHosts = map[string]int8{}
)

func zwVerdict(ip string) int8 {
	zwMu.Lock()
	defer zwMu.Unlock()
	return zwHosts[ip]
}

func zwSet(ip string, v int8) {
	zwMu.Lock()
	if zwHosts[ip] == zwUnknown {
		zwHosts[ip] = v
	}
	zwMu.Unlock()
}

// noData is a handshake that sends nothing: a bare ACK.
type noData struct{}

func (noData) GetData(string) []byte { return nil }
func (noData) Verify(string) string  { return "" }

func sendBareAck(p *packet_metadata) {
	ack, _ := constructData(noData{}, p, true, false)
	sendPacket(ack)
}
