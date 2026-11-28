// Modified by Anemon (2026): see NOTICE. Changes in this file: the probe
// sends a ClientHello a current client would send (TLS 1.3 and 1.2, X25519,
// current signature algorithms, ALPN, SNI from the target or -sni) instead of
// LZR's 2012-era hello, which is kept as the tls-legacy probe.

package tls

import (
	"crypto/rand"
	"encoding/binary"
	"strings"

	"bytes"

	"github.com/anemon-ai/ghostwire"
)

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

// GetData is used when no target is known: SNI from -sni only.
func (h *HandshakeMod) GetData(dst string) []byte {
	return ClientHello(ghostwire.SNI())
}

// GetDataFor sends the target's hostname as SNI, else -sni.
func (h *HandshakeMod) GetDataFor(t ghostwire.Target) []byte {
	return ClientHello(ghostwire.SNIFor(t))
}

func (h *HandshakeMod) Verify(data string) string {
	return VerifyRecord(data)
}

// cipherSuites: TLS 1.3, then ECDHE AEAD for TLS 1.2, then a few CBC and RSA
// suites so TLS 1.0-1.2 servers without AEAD still answer. No RC4 or 3DES.
var cipherSuites = []uint16{
	0x1301, 0x1302, 0x1303, // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	0xc02b, 0xc02f, 0xc02c, 0xc030, // ECDHE-ECDSA/RSA AES-GCM
	0xcca9, 0xcca8, // ECDHE-ECDSA/RSA CHACHA20-POLY1305
	0xc009, 0xc013, 0xc00a, 0xc014, // ECDHE-ECDSA/RSA AES-CBC-SHA
	0x009c, 0x009d, 0x002f, 0x0035, // RSA AES-GCM, AES-CBC-SHA
}

// signatureAlgorithms: ECDSA, RSA-PSS and PKCS#1 with SHA-2, then SHA-1 last.
var signatureAlgorithms = []uint16{
	0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0203, 0x0201,
}

// ClientHello builds a complete TLS record holding a ClientHello. It fits in
// one TCP segment: no post-quantum key share (over 1 KB on its own).
func ClientHello(sni string) []byte {
	random := make([]byte, 32)
	rand.Read(random)
	sessionID := make([]byte, 32) // TLS 1.3 middlebox compatibility
	rand.Read(sessionID)
	x25519 := make([]byte, 32) // key share: the handshake is never completed
	rand.Read(x25519)

	var ext []byte
	add := func(typ uint16, data []byte) {
		ext = binary.BigEndian.AppendUint16(ext, typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
		ext = append(ext, data...)
	}
	u16list := func(prefixLen int, vals ...uint16) []byte {
		var b []byte
		for _, v := range vals {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		if prefixLen == 1 {
			return append([]byte{byte(len(b))}, b...)
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}

	if sni != "" {
		name := []byte(sni)
		entry := append([]byte{0x00}, binary.BigEndian.AppendUint16(nil, uint16(len(name)))...)
		entry = append(entry, name...)
		add(0x0000, append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...)) // server_name
	}
	add(0x0017, nil)                                // extended_master_secret
	add(0xff01, []byte{0x00})                       // renegotiation_info
	add(0x000a, u16list(2, 0x001d, 0x0017, 0x0018)) // supported_groups: x25519, secp256r1, secp384r1
	add(0x000b, []byte{0x01, 0x00})                 // ec_point_formats: uncompressed
	add(0x0023, nil)                                // session_ticket
	alpn := []byte{0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	add(0x0010, append(binary.BigEndian.AppendUint16(nil, uint16(len(alpn))), alpn...)) // ALPN
	add(0x0005, []byte{0x01, 0x00, 0x00, 0x00, 0x00})                                   // status_request (OCSP)
	add(0x000d, u16list(2, signatureAlgorithms...))                                     // signature_algorithms
	add(0x0012, nil)                                                                    // signed_certificate_timestamp
	share := append([]byte{0x00, 0x1d, 0x00, 0x20}, x25519...)
	add(0x0033, append(binary.BigEndian.AppendUint16(nil, uint16(len(share))), share...)) // key_share
	add(0x002d, []byte{0x01, 0x01})                                                       // psk_key_exchange_modes: psk_dhe_ke
	add(0x002b, u16list(1, 0x0304, 0x0303, 0x0302, 0x0301))                               // supported_versions

	var hello []byte
	hello = append(hello, 0x03, 0x03) // legacy_version TLS 1.2
	hello = append(hello, random...)
	hello = append(hello, byte(len(sessionID)))
	hello = append(hello, sessionID...)
	hello = append(hello, u16list(2, cipherSuites...)...)
	hello = append(hello, 0x01, 0x00) // compression: null
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(ext)))
	hello = append(hello, ext...)

	hs := append([]byte{0x01, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}, hello...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

// VerifyRecord names a reply that starts with a TLS (or SSL 3.0) record.
func VerifyRecord(data string) string {

	datab := []byte(data)
	if len(datab) < 3 {
		return ""
	}
	if strings.Contains(data, "HTTPS") {
		return "tls"
	}

	//http://blog.fourthbit.com/2014/12/23/traffic-analysis-of-an-ssl-slash-tls-session/
	// Record Type Values       dec      hex
	// -------------------------------------
	// CHANGE_CIPHER_SPEC        20     0x14
	// ALERT                     21     0x15
	// HANDSHAKE                 22     0x16
	// APPLICATION_DATA          23     0x17
	//Version Values            dec     hex
	// -------------------------------------
	// SSL 3.0                   3,0  0x0300
	// TLS 1.0                   3,1  0x0301
	// TLS 1.1                   3,2  0x0302
	// TLS 1.2                   3,3  0x0303
	// TLS 1.3                   3,4  0x0304

	if bytes.Equal([]byte(data[0:1]), []byte{0x16}) ||
		bytes.Equal([]byte(data[0:1]), []byte{0x14}) ||
		bytes.Equal([]byte(data[0:1]), []byte{0x15}) ||
		bytes.Equal([]byte(data[0:1]), []byte{0x17}) {
		if bytes.Equal([]byte(data[1:3]), []byte{0x03, 0x01}) ||
			bytes.Equal([]byte(data[1:3]), []byte{0x03, 0x02}) ||
			bytes.Equal([]byte(data[1:3]), []byte{0x03, 0x03}) ||
			bytes.Equal([]byte(data[1:3]), []byte{0x03, 0x04}) {
			return "tls"
		} else if bytes.Equal([]byte(data[1:3]), []byte{0x03, 0x00}) {
			return "ssl"
		}
	}
	return ""
}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("tls", &h)
}
