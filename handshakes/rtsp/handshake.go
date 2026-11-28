// Modified by Anemon (2026): see NOTICE. Changes in this file: OPTIONS * with CSeq (RTSP requires an absolute URL or "*", and CSeq; servers closed LZR's request).

package rtsp

import (
	"strings"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	data := []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	return data
}

func (h *HandshakeMod) Verify(data string) string {

	if strings.Contains(data, "RTSP") {
		return "rtsp"
	}
	return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("rtsp", &h)
}
