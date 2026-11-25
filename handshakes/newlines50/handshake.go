package newlines50

import (
	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n")
    return data
}

func (h *HandshakeMod) Verify( data string ) string {
    return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "newlines50", &h )
}

