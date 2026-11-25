package wait

import (
	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

//server first protocol
func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte("")
	return data
}

func (h *HandshakeMod) Verify( data string ) string {
	return ""
}


func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "wait", &h )
}

