// Modified by Anemon (2026): see NOTICE. User-Agent from -userAgent (default:
// current Chrome), Host from the target's hostname, IPv6 Host in brackets.

package ipp

import (
	"strings"

	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	return ghostwire.HTTPRequest("POST", "/ipp", ghostwire.Target{IP: dst}, [2]string{"Content-Type", "application/ipp"})
}

func (h *HandshakeMod) GetDataFor(t ghostwire.Target) []byte {
	return ghostwire.HTTPRequest("POST", "/ipp", t, [2]string{"Content-Type", "application/ipp"})
}

func (h *HandshakeMod) Verify(data string) string {

	if strings.Contains(data, "ipp") &&
		strings.Contains(data, "200 OK") {

		if strings.Contains(data, "attributes-charset") ||
			strings.Contains(data, "print") {
			return "ipp"
		}
	}
	return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("ipp", &h)
}
