// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ssh

import "testing"

func TestVerify(t *testing.T) {
	var h HandshakeMod
	for _, c := range []struct{ in, want string }{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "ssh"},
		{"SSH-2.0-dropbear_2016.74\r\n\x00\x00\x01\xfc\x0a\x14\xa7\xc3", "ssh"}, // banner + binary KEXINIT
		{"Welcome\r\nSSH-2.0-OpenSSH_8.0\r\n", "ssh"},                           // RFC 4253: lines before
		{"SSH-1.99-Cisco-1.25\n", "ssh"},
		{"Exceeded MaxStartups\r\n", "ssh"},
		{"Not allowed at this time\r\n", "ssh"},
		{"HTTP/1.1 400 Bad Request\r\n", ""},
		{"\x16\x03\x03\x00\x59\x02", ""},
		{"", ""},
	} {
		if got := h.Verify(c.in); got != c.want {
			t.Errorf("Verify(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
