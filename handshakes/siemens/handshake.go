package siemens

import (
	"encoding/hex"
	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	datas := "0300001611e00000000400c1020100c2020200c0010a"
	data, _ := hex.DecodeString(datas)
	return data
}

func (h *HandshakeMod) Verify(data string) string {

	datab := []byte(data)
	if len(datab) < 6 {
		return ""
	}
	size := datab[4]
	pduType := datab[5]
	if int(size)+1 != len(datab[4:]) || pduType != 0xd0 {
		return ""
	}
	return "siemens"
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("siemens", &h)
}
