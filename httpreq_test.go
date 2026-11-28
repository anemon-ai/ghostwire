// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"strings"
	"testing"
	"time"
)

func TestHostHeader(t *testing.T) {
	for _, c := range []struct {
		t    Target
		want string
	}{
		{Target{IP: "192.0.2.1"}, "192.0.2.1"},
		{Target{IP: "2001:0db8:0000:0000:0000:0000:0000:0001"}, "[2001:0db8:0000:0000:0000:0000:0000:0001]"},
		{Target{IP: "192.0.2.1", Hostname: "www.example.org"}, "www.example.org"},
	} {
		if got := HostHeader(c.t); got != c.want {
			t.Errorf("HostHeader(%+v) = %q, want %q", c.t, got, c.want)
		}
	}
}

func TestHTTPRequestUserAgent(t *testing.T) {
	old := *userAgent
	defer func() { *userAgent = old }()

	*userAgent = ""
	req := string(HTTPRequest("GET", "/", Target{IP: "192.0.2.1"}))
	if !strings.HasPrefix(req, "GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n") || !strings.HasSuffix(req, "\r\n\r\n") {
		t.Fatalf("malformed request: %q", req)
	}
	if !strings.Contains(req, "User-Agent: "+DefaultUserAgent+"\r\n") || !strings.Contains(DefaultUserAgent, "Chrome/157.0.0.0 Safari/537.36") {
		t.Fatalf("default User-Agent missing: %q", req)
	}
	if strings.Count(req, "Host:") != 1 {
		t.Fatalf("Host header not exactly once: %q", req)
	}

	*userAgent = "Mozilla/5.0 (compatible; ConspexScanner/1.0; +https://conspex-scanner.com/)"
	req = string(HTTPRequest("POST", "/ipp", Target{IP: "192.0.2.1"}, [2]string{"Content-Type", "application/ipp"}))
	if !strings.Contains(req, "User-Agent: Mozilla/5.0 (compatible; ConspexScanner/1.0; +https://conspex-scanner.com/)\r\n") ||
		!strings.Contains(req, "Content-Type: application/ipp\r\n") {
		t.Fatalf("-userAgent or extra header not applied: %q", req)
	}
}

func TestWaitDuration(t *testing.T) {
	old := *waitSec
	defer func() { *waitSec = old }()
	*waitSec = 3
	if WaitDuration() != 3*time.Second {
		t.Fatal("-wait not applied")
	}
}
