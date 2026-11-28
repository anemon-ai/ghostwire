// Modified by Anemon (2026): see NOTICE. Changes in this file: the second byte must be a negotiation command (0xfb-0xfe); 0xff matched BGP's marker.

package telnet

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

// server first protocol
func (h *HandshakeMod) GetData(dst string) []byte {
	data := []byte("")
	return data
}

func (h *HandshakeMod) Verify(data string) string {
	if len(data) < 2 {
		return ""
	}
	if strings.Contains(ToLower(data), "telnet") {
		return "telnet"
	}

	// option negotiation: IAC followed by WILL, WONT, DO or DONT. LZR also
	// took 0xff, which is IAC itself (an escaped data byte) and matched BGP's
	// marker of sixteen 0xff bytes.
	if data[1] == byte(0xfe) ||
		data[1] == byte(0xfd) || data[1] == byte(0xfc) ||
		data[1] == byte(0xfb) {
		return "telnet"
	}
	//response to HTTP
	/*if strings.Contains( data, "Auth Result") &&
		strings.Contains( data, "Server Time") &&
		strings.Contains( data, "IP Address") {
		return "telnet"
	}*/

	return ""
}

//more efficient string toLower
//https://github.com/golang/go/issues/17859

func ToLower(s string) string {
	b := make([]byte, len(s))
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = byte(c)
	}
	return string(b)
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("telnet", &h)
}
