package rtsp

import (
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData( dst string ) []byte {
	data := []byte("OPTIONS / RTSP/1.0\r\n\r\n")
    return data
}

func (h *HandshakeMod) Verify( data string ) string {

    if strings.Contains( data, "RTSP" ){
         return "rtsp"
    }
    return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake( "rtsp", &h )
}

