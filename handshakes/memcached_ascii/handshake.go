package memcached_ascii

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte("stats\r\n")
    return data
}

func (h *HandshakeMod) Verify( data string ) string {
    if strings.Contains( data, "STAT" ) &&
		strings.Contains( data, "pid" ){
		return "memcached_ascii"
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "memcached_ascii", &h )
}

