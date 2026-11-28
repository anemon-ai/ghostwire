// Modified by Anemon (2026): see NOTICE. User-Agent from -userAgent (default:
// current Chrome), Host from the target's hostname, IPv6 Host in brackets.

package http

import (
	"strings"

	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	return ghostwire.HTTPRequest("GET", "/", ghostwire.Target{IP: dst})
}

func (h *HandshakeMod) GetDataFor(t ghostwire.Target) []byte {
	return ghostwire.HTTPRequest("GET", "/", t)
}

func (h *HandshakeMod) Verify(data string) string {

	if !strings.Contains(data, "HTTPS") &&
		(strings.Contains(data, "HTTP") || strings.Contains(data, "html") ||
			strings.Contains(data, "HTML") || strings.Contains(data, "<h1>")) {
		return "http"
	}
	return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("http", &h)
}
