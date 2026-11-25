package x11

import (
	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte("\x6c\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    return data
}

func (h *HandshakeMod) Verify( data string ) string {
    return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "x11", &h )
}

