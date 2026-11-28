// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestRefusal(t *testing.T) {
	for _, c := range []struct{ in, proto, reason string }{
		{"Exceeded MaxStartups\r\n", "ssh", "maxstartups"},
		{"Not allowed at this time\r\n", "ssh", "penalty"},
		{"Not allowed at this time, because reasons\r\n", "", ""},
		{"HTTP/1.1 503 Exceeded MaxStartups\r\n", "", ""},
		{"", "", ""},
	} {
		p, r := Refusal(c.in)
		if p != c.proto || r != c.reason {
			t.Errorf("Refusal(%q) = %q, %q; want %q, %q", c.in, p, r, c.proto, c.reason)
		}
	}
}

func TestVerifySAPartialAck(t *testing.T) {
	stored := &packet_metadata{Seqnum: 1000, Acknum: 5000, LZRResponseL: 122}
	for _, c := range []struct {
		name string
		recv packet_metadata
		want bool
	}{
		{"data acknowledging the whole probe", packet_metadata{Seqnum: 1001, Acknum: 5122, Data: "x"}, true},
		{"data acknowledging none of the probe", packet_metadata{Seqnum: 1001, Acknum: 5000, Data: "SSH-2.0-x"}, true},
		{"data acknowledging part of the probe", packet_metadata{Seqnum: 1001, Acknum: 5050, Data: "x"}, true},
		{"pure ACK acknowledging none of the probe", packet_metadata{Seqnum: 1001, Acknum: 5000}, false},
		{"data acknowledging beyond the probe", packet_metadata{Seqnum: 1001, Acknum: 5200, Data: "x"}, false},
		{"data acknowledging before our ISN", packet_metadata{Seqnum: 1001, Acknum: 4999, Data: "x"}, false},
		{"data at a wrong sequence number", packet_metadata{Seqnum: 1500, Acknum: 5000, Data: "x"}, false},
		{"RST without ack", packet_metadata{Seqnum: 1001, Acknum: 0, RST: true}, true},
	} {
		recv := c.recv
		if got := verifySA(stored, &recv); got != c.want {
			t.Errorf("%s: verifySA = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestFingerprintDataFields(t *testing.T) {
	raw := "\x15\x03\x03\x00\x02\x02\x28\xff"
	p := &packet_metadata{Data: raw}
	p.fingerprintData(nil)
	got, err := base64.StdEncoding.DecodeString(p.DataB64)
	if err != nil || string(got) != raw {
		t.Fatalf("data_b64 does not hold the exact bytes: %q", got)
	}
	q := &packet_metadata{Data: "Exceeded MaxStartups\r\n"}
	q.fingerprintData(nil)
	if q.Refused != "maxstartups" {
		t.Fatalf("refused = %q, want maxstartups", q.Refused)
	}
	e := &packet_metadata{}
	e.fingerprintData(nil)
	if e.DataB64 != "" || e.Refused != "" {
		t.Fatal("empty reply got data_b64 or refused")
	}
}

func TestPacerSpreadsEvenly(t *testing.T) {
	// 500 a second in 10 ms steps: 5 per step, never a burst of 500
	p := newPacer(500, 10*time.Millisecond)
	defer p.stop()
	start := time.Now()
	stamps := make([]time.Duration, 0, 100)
	for range 100 {
		p.wait()
		stamps = append(stamps, time.Since(start))
	}
	total := stamps[len(stamps)-1]
	if total < 150*time.Millisecond || total > 400*time.Millisecond {
		t.Fatalf("100 events at 500/s took %v, want about 200 ms", total)
	}
	// no 10 ms window holds more than 2 steps' worth
	for i := range stamps {
		n := 0
		for j := i; j < len(stamps) && stamps[j]-stamps[i] < 10*time.Millisecond; j++ {
			n++
		}
		if n > 11 {
			t.Fatalf("%d events within 10 ms: a burst", n)
		}
	}
}
