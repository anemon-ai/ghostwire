// Copyright 2020 The Board of Trustees of The Leland Stanford Junior University
// Modified by Anemon (2026): see NOTICE. LZR's original TLS probe, kept as
// tls-legacy for comparison and for servers that answer only the old offer.
// Licensed under the Apache License, Version 2.0.

package tlslegacy

import (
	"crypto/rand"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct{}

// GetData returns LZR's ClientHello (TLS 1.2 at most, no SNI or ALPN).
func (h *HandshakeMod) GetData(dst string) []byte {
	data := []byte("\x16\x03\x01\x00\x75\x01\x00\x00\x71\x03\x03")
	token := make([]byte, 32)
	rand.Read(token)
	data2 := []byte("\x00\x00\x1a\xc0\x2f\xc0\x2b\xc0\x11\xc0\x07\xc0\x13\xc0\x09\xc0\x14\xc0\x0a\x00\x05\x00\x2f\x00\x35\xc0\x12\x00\x0a\x01\x00\x00\x2e\x00\x05\x00\x05\x01\x00\x00\x00\x00\x00\x0a\x00\x08\x00\x06\x00\x17\x00\x18\x00\x19\x00\x0b\x00\x02\x01\x00\x00\x0d\x00\x0a\x00\x08\x04\x01\x04\x03\x02\x01\x02\x03\xff\x01\x00\x01\x00")
	data = append(data, token...)
	return append(data, data2...)
}

// Verify names nothing: the tls probe's Verify already names any TLS reply,
// so a reply is labelled tls whichever of the two probes drew it.
func (h *HandshakeMod) Verify(data string) string { return "" }

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("tls-legacy", &h)
}
