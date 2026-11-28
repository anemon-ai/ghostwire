// Modified by Anemon (2026): see NOTICE. Changes in this file: well-formed SMB1 negotiate (LZR's header was 3 bytes short, which servers reject) offering the SMB 2 dialects, so servers with SMB1 disabled answer too.

package smb

import (
	"encoding/binary"
	"strings"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

// GetData is an SMB1 NEGOTIATE (32-byte header) offering NT LM 0.12, SMB
// 2.002 and SMB 2.???: an SMB1 server answers in SMB1, an SMB2/3 server
// (current Windows and Samba, SMB1 disabled) with an SMB2 negotiate response.
func (h *HandshakeMod) GetData(dst string) []byte {
	var body []byte
	for _, d := range []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"} {
		body = append(body, 0x02)
		body = append(body, d...)
		body = append(body, 0x00)
	}
	hdr := []byte{0xff, 'S', 'M', 'B', 0x72, // command: negotiate
		0, 0, 0, 0, // status
		0x18,       // flags: case-insensitive, canonical paths
		0x53, 0xc8, // flags2: unicode, NT status, extended security, long names
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // PID high, signature, reserved
		0, 0, 0xff, 0xfe, 0, 0, 0, 0} // TID, PID, UID, MID
	msg := append(hdr, 0x00) // word count
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(body)))
	msg = append(msg, body...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...) // NetBIOS session length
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
