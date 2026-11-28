// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/anemon-ai/ghostwire"
)

func testCert(t *testing.T) gotls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bench.local"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"bench.local"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve feeds hello to a Go TLS server and returns its first reply bytes and
// what it saw of the hello.
func serve(t *testing.T, hello []byte, maxVersion uint16) ([]byte, *gotls.ClientHelloInfo) {
	cert := testCert(t)
	var seen *gotls.ClientHelloInfo
	cfg := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MaxVersion:   maxVersion,
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(ch *gotls.ClientHelloInfo) (*gotls.Config, error) {
			seen = ch
			return nil, nil
		},
	}
	c, s := net.Pipe()
	defer c.Close()
	go func() {
		srv := gotls.Server(s, cfg)
		srv.Handshake()
		s.Close()
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go c.Write(hello)
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no reply from the Go TLS server: %v", err)
	}
	return buf[:n], seen
}

func TestClientHelloTLS13(t *testing.T) {
	reply, seen := serve(t, ClientHello("bench.local"), gotls.VersionTLS13)
	if v, a := ghostwire.ParseTLSReply(reply); v != "TLS 1.3" || a != "" {
		t.Fatalf("reply parsed as %q %q, want TLS 1.3", v, a)
	}
	if seen == nil || seen.ServerName != "bench.local" {
		t.Fatalf("server did not see the SNI: %+v", seen)
	}
	if len(seen.SupportedProtos) != 2 || seen.SupportedProtos[0] != "h2" {
		t.Fatalf("ALPN not seen: %v", seen.SupportedProtos)
	}
}

func TestClientHelloTLS12Server(t *testing.T) {
	reply, _ := serve(t, ClientHello(""), gotls.VersionTLS12)
	if v, _ := ghostwire.ParseTLSReply(reply); v != "TLS 1.2" {
		t.Fatalf("TLS 1.2-only server: reply parsed as %q, want TLS 1.2", v)
	}
	if VerifyRecord(string(reply)) != "tls" {
		t.Fatal("reply not named tls")
	}
}

func TestClientHelloNoSNI(t *testing.T) {
	_, seen := serve(t, ClientHello(""), gotls.VersionTLS13)
	if seen == nil || seen.ServerName != "" {
		t.Fatalf("SNI sent although none was given: %+v", seen)
	}
}

func TestClientHelloFitsOneSegment(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if n := len(ClientHello(long)); n > 1400 {
		t.Fatalf("ClientHello with a 253-character SNI is %d bytes", n)
	}
	if n := len(ClientHello("")); n < 200 || n > 600 {
		t.Fatalf("ClientHello without SNI is %d bytes", n)
	}
}

func TestClientHelloIsRandom(t *testing.T) {
	a, b := ClientHello(""), ClientHello("")
	if string(a) == string(b) {
		t.Fatal("two hellos identical: random, session id or key share not random")
	}
}
