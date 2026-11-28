// Modified by Anemon (2026): see NOTICE. Changes in this file: a connection confirm carrying an RDP negotiation response or failure is recognised (servers other than Windows, such as xrdp, do not echo LZR's reference).

package rdp

import (
	"bytes"
	"encoding/hex"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {

	datas := "0300002621e00000feca00436f6f6b69653a206d737473686173683d0d0a0100080001000000"

	data, _ := hex.DecodeString(datas)
	return data
}

// Verify recognises the X.224 connection confirm (TPKT version 3, CC TPDU)
// that answers RDP's connection request: LZR's exact Windows reply, or any
// confirm carrying an RDP negotiation response (2) or failure (3) of 8 bytes.
func (h *HandshakeMod) Verify(data string) string {
	b := []byte(data)
	if len(b) >= 10 && bytes.Equal(b[0:10], []byte("\x03\x00\x00\x13\x0e\xd0\xfe\xca\x12\x34")) {
		return "rdp"
	}
	if len(b) < 19 || b[0] != 0x03 || b[1] != 0x00 || b[5]&0xf0 != 0xd0 {
		return ""
	}
	if (b[11] == 0x02 || b[11] == 0x03) && b[13] == 0x08 && b[14] == 0x00 {
		return "rdp"
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("rdp", &h)
}
