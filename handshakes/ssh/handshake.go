// Modified by Anemon (2026): see NOTICE. Changes in this file: version line recognised when binary data follows; OpenSSH refusals.

package ssh

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
	"unicode/utf8"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	data := []byte("SSH-2.0-Go\r\n")
	return data
}

func (h *HandshakeMod) Verify(data string) string {
	if data == "" {
		return ""
	}
	// an SSH version line, even when binary data (the key exchange) follows
	// in the same reply
	if hasVersionLine(data) {
		return "ssh"
	}
	// an SSH server turning the connection away
	if proto, _ := ghostwire.Refusal(data); proto == "ssh" {
		return "ssh"
	}
	if !isASCII(data) {
		return ""
	}

	dl := ToLower(data)
	if strings.Contains(dl, "ssh") &&
		!strings.Contains(dl, "not implemented") &&
		!strings.Contains(dl, "bad") {
		return "ssh"
	}
	return ""
}

// hasVersionLine reports whether a line of the reply starts with an SSH
// protocol version string (RFC 4253 section 4.2 allows other lines before it).
func hasVersionLine(data string) bool {
	for line := range strings.SplitSeq(data, "\n") {
		if strings.HasPrefix(line, "SSH-2.0-") || strings.HasPrefix(line, "SSH-1.") {
			return true
		}
	}
	return false
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("ssh", &h)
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

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
