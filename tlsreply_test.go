// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import "testing"

func TestParseTLSReplyAlert(t *testing.T) {
	for _, c := range []struct {
		in    string
		alert string
	}{
		{"\x15\x03\x03\x00\x02\x02\x28", "handshake_failure(40)"},
		{"\x15\x03\x01\x00\x02\x02\x46", "protocol_version(70)"},
		{"\x15\x03\x03\x00\x02\x02\x70", "unrecognized_name(112)"},
		{"\x15\x03\x03\x00\x02\x02\xfe", "alert(254)"},
	} {
		if v, a := ParseTLSReply([]byte(c.in)); v != "" || a != c.alert {
			t.Errorf("%x: %q %q, want alert %q", c.in, v, a, c.alert)
		}
	}
	if v, a := ParseTLSReply([]byte("HTTP/1.1 400")); v != "" || a != "" {
		t.Errorf("HTTP parsed as TLS: %q %q", v, a)
	}
}

// tlsStub names TLS records like the tls probe (which lives in a package that
// imports this one, so it cannot be loaded here).
type tlsStub struct{}

func (tlsStub) GetData(string) []byte { return nil }
func (tlsStub) Verify(d string) string {
	if len(d) > 2 && (d[0] == 0x15 || d[0] == 0x16) && d[1] == 0x03 {
		return "tls"
	}
	return ""
}

func TestTLSFieldsOnlyForTLS(t *testing.T) {
	if _, ok := GetHandshake("tls"); !ok {
		AddHandshake("tls", tlsStub{})
	}
	p := &packet_metadata{Data: "\x15\x03\x03\x00\x02\x02\x28"}
	p.fingerprintData(nil)
	if p.TLSAlert != "handshake_failure(40)" {
		t.Fatalf("tls_alert = %q", p.TLSAlert)
	}
	q := &packet_metadata{Data: "SSH-2.0-OpenSSH_9.6\r\n"}
	q.fingerprintData(nil)
	if q.TLSAlert != "" || q.TLSVersion != "" {
		t.Fatal("TLS fields on an SSH reply")
	}
}

func TestParseTargetHostname(t *testing.T) {
	ip, port, host, err := parseTarget("192.0.2.10;443;Bench.Local")
	if err != nil || ip != "192.0.2.10" || port != 443 || host != "bench.local" {
		t.Fatalf("got %q %d %q %v", ip, port, host, err)
	}
	for _, bad := range []string{"192.0.2.10;443;192.0.2.1", "192.0.2.10;443;bad_name", "192.0.2.10;443;-x.com", "192.0.2.10;443;a;b"} {
		if _, _, _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) accepted", bad)
		}
	}
	if !ValidHostname("conspex-scanner.com") || ValidHostname("") || ValidHostname("::1") {
		t.Fatal("ValidHostname")
	}
}

func TestHostnameFollowsConnection(t *testing.T) {
	m := NewpState()
	m.update(&packet_metadata{Saddr: "192.0.2.20", Sport: 443, Hostname: "bench.local"})
	m.update(&packet_metadata{Saddr: "192.0.2.20", Sport: 443, Seqnum: 7}) // a captured packet
	got, _ := m.find(&packet_metadata{Saddr: "192.0.2.20", Sport: 443})
	if got.Hostname != "bench.local" {
		t.Fatalf("hostname lost: %q", got.Hostname)
	}
}
