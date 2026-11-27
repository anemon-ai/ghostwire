package smb

import (
	"encoding/hex"
	"github.com/anemon-ai/ghostwire"
	"strings"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	datas := "00000027ff534d427200000000000000000000000000000000000000000e00024e54204c4d20302e313200"
	data, _ := hex.DecodeString(datas)
	return data
}

func (h *HandshakeMod) Verify(data string) string {
	if strings.Contains(data, "SMB") {
		return "smb"
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("smb", &h)
}
