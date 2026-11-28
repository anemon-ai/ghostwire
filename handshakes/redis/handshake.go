// Modified by Anemon (2026): see NOTICE. Changes in this file: Redis error replies recognised as decisive (they echo the client's text, which other rules matched).

package redis

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {

	data := []byte("\x2a\x31\x0d\x0a\x24\x34\x0d\x0a\x50\x49\x4e\x47\x0d\x0a")
	return data
}

func (h *HandshakeMod) Verify(data string) string {
	if (len(data) == 7 && strings.Contains(data, "PONG")) ||
		strings.Contains(data, "Redis") {
		return "redis"
	}
	//thats how it deals with wrong handshake
	if strings.Contains(data, "-ERR unknown") {
		return "redis"
	}
	return ""
}

// Decisive reports a reply in Redis's own error format, which echoes the
// command it did not understand: "-ERR unknown command 'SSH-2.0-Go', with
// args beginning with: ". It names Redis whatever the echoed text contains.
func (h *HandshakeMod) Decisive(data string) bool {
	return (strings.HasPrefix(data, "-ERR unknown command '") && strings.Contains(data, "', with args beginning with:")) ||
		strings.HasPrefix(data, "-ERR wrong number of arguments for '") ||
		strings.HasPrefix(data, "-NOAUTH ") ||
		strings.HasPrefix(data, "-DENIED Redis")
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("redis", &h)
}
