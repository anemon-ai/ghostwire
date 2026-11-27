// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import "testing"

func TestVerifySAClosedPortRST(t *testing.T) {
	syn := &packet_metadata{Seqnum: 0xfffffff0, ExpectedRToLZR: SYN_ACK}
	rst := &packet_metadata{RST: true, ACK: true, Seqnum: 0, Acknum: 0xfffffff1}
	if !verifySA(syn, rst) {
		t.Fatal("RST|ACK acknowledging our SYN rejected")
	}
	bad := &packet_metadata{RST: true, ACK: true, Acknum: 12345}
	if verifySA(syn, bad) {
		t.Fatal("RST acknowledging something else accepted")
	}
}

func TestVerifySAWraps(t *testing.T) {
	// ISN at the top of the sequence space: ISN+1 wraps to 0
	syn := &packet_metadata{Seqnum: 0xffffffff, ExpectedRToLZR: SYN_ACK}
	sa := &packet_metadata{SYN: true, ACK: true, Acknum: 0}
	if !verifySA(syn, sa) {
		t.Fatal("SYN-ACK acknowledging a wrapped ISN rejected")
	}
	// probe of 10 bytes starting 4 bytes before the wrap
	stored := &packet_metadata{Seqnum: 7, Acknum: 0xfffffffc, LZRResponseL: 10}
	if !verifySA(stored, &packet_metadata{Seqnum: 8, Acknum: 6, Data: "x"}) {
		t.Fatal("full acknowledgement across the wrap rejected")
	}
	if !verifySA(stored, &packet_metadata{Seqnum: 8, Acknum: 1, Data: "x"}) {
		t.Fatal("partial acknowledgement across the wrap rejected")
	}
}

func TestHafOncePerHost(t *testing.T) {
	if !hafStart("198.51.100.1") {
		t.Fatal("first port of a host did not start the test")
	}
	if hafStart("198.51.100.1") {
		t.Fatal("second port of the same host started it again")
	}
	if !hafStart("198.51.100.2") {
		t.Fatal("another host did not start its own test")
	}
	hafResponse("198.51.100.1")
	hafResponse("198.51.100.1")
	if got := hafResponses("198.51.100.1"); got != 2 {
		t.Fatalf("responses = %d, want 2", got)
	}
}

func TestRandomISNUsesFullSpace(t *testing.T) {
	high := false
	for range 64 {
		if randomISN() > 65535 {
			high = true
		}
	}
	if !high {
		t.Fatal("ISNs stay below 65,536")
	}
}

func TestZeroWindowVerdict(t *testing.T) {
	ip := "203.0.113.9"
	if zwVerdict(ip) != zwUnknown {
		t.Fatal("new host has a verdict")
	}
	zwSet(ip, zwOpens)
	zwSet(ip, zwNeverOpens) // the first verdict stands
	if zwVerdict(ip) != zwOpens {
		t.Fatal("verdict overwritten")
	}
}
