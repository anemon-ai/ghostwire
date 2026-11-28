// Modified by Anemon (2026): see NOTICE. Changes in this file: a TNS reply header (accept, refuse, redirect, resend) is recognised; LZR matched only the listener's refusal text.

package oracle

import (
	"encoding/hex"
	"strings"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {

	datas := "006d0000010000000138012c0c412000ffff7f08000001000033003a000008004141000000000000000000000000000000000000000000000000284445534352495054494f4e3d28434f4e4e4543545f444154413d284349443d2850524f4752414d3d6c7a724f524129292929"
	data, _ := hex.DecodeString(datas)
	return data
}

// Verify recognises the listener's refusal text (LZR's rule) or a TNS reply
// header: length of at least 8, packet checksum and header checksum zero,
// type accept (2), refuse (4), redirect (5) or resend (11), flags zero.
func (h *HandshakeMod) Verify(data string) string {
	if strings.Contains(data, "DESCRIPTION=(") && strings.Contains(data, "(EMFI=4)") {
		return "oracle"
	}
	b := []byte(data)
	if len(b) < 8 {
		return ""
	}
	length := int(b[0])<<8 | int(b[1])
	if length < 8 || b[2] != 0 || b[3] != 0 || b[5] != 0 || b[6] != 0 || b[7] != 0 {
		return ""
	}
	switch b[4] {
	case 2, 4, 5, 11:
		return "oracle"
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("oracle", &h)
}
