// Modified by Anemon (2026): see NOTICE. Changes in this file: the setup reply is recognised (LZR's rule never matched).

package x11

import (
	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

// GetData is an X11 connection setup request, little-endian ('l'), protocol
// 11.0, no authorisation.
func (h *HandshakeMod) GetData(dst string) []byte {
	data := []byte("\x6c\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	return data
}

// Verify recognises the setup reply: Failed (0) or Success (1) with protocol
// major version 11 in the request's byte order, or Authenticate (2) with its
// five unused bytes zero.
func (h *HandshakeMod) Verify(data string) string {
	b := []byte(data)
	if len(b) < 8 {
		return ""
	}
	switch b[0] {
	case 0, 1:
		if b[2] == 11 && b[3] == 0 {
			return "x11"
		}
	case 2:
		if b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 {
			return "x11"
		}
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("x11", &h)
}
