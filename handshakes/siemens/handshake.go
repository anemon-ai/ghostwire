// Modified by Anemon (2026): see NOTICE. Changes in this file: the connection confirm must carry S7's TSAP parameters, so other COTP services (RDP) are not named S7.

package siemens

import (
	"encoding/hex"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	datas := "0300001611e00000000400c1020100c2020200c0010a"
	data, _ := hex.DecodeString(datas)
	return data
}

// Verify recognises the COTP connection confirm of an S7 server: TPKT, a CC
// TPDU whose length matches, and a calling or called TSAP parameter (0xc1,
// 0xc2) among the parameters that follow the fixed part.
func (h *HandshakeMod) Verify(data string) string {
	b := []byte(data)
	if len(b) < 11 || b[0] != 0x03 || b[1] != 0x00 {
		return ""
	}
	size := int(b[4])
	if size+1 != len(b[4:]) || b[5] != 0xd0 {
		return ""
	}
	for p := b[11:]; len(p) >= 2; {
		code, l := p[0], int(p[1])
		if 2+l > len(p) {
			return ""
		}
		if code == 0xc1 || code == 0xc2 {
			return "siemens"
		}
		p = p[2+l:]
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("siemens", &h)
}
