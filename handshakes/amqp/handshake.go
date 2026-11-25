package amqp

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte{'A', 'M', 'Q', 'P', 0, 1, 0, 0}
    return data
}

func (h *HandshakeMod) Verify( data string ) string {

    if strings.Contains( data, "AMQP" ){
         return "amqp"
    }
    return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "amqp", &h )
}

