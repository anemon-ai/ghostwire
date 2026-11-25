package vnc

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

//server first protocol
func (h *HandshakeMod) GetData( dst string ) []byte {
    return []byte("")
}

func (h *HandshakeMod) Verify( data string ) string {
	if strings.Contains( data, "RFB" ) {
         return "vnc"
	}
    return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "vnc", &h )
}

