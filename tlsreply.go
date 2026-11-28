// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"encoding/binary"
	"fmt"
)

// ParseTLSReply reads the first TLS record of a reply: the version the server
// chose (from a ServerHello, TLS 1.3 through its supported_versions
// extension) or the alert it sent. Anything else gives "", "".
func ParseTLSReply(b []byte) (version string, alert string) {
	if len(b) < 5 {
		return "", ""
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	body := b[5:]
	if len(body) > recLen {
		body = body[:recLen]
	}
	switch b[0] {
	case 0x15: // alert: level, description
		if len(body) >= 2 {
			return "", alertName(body[1])
		}
	case 0x16: // handshake
		if len(body) >= 4 && body[0] == 0x02 { // ServerHello
			return serverHelloVersion(body[4:])
		}
	}
	return "", ""
}

func serverHelloVersion(sh []byte) (string, string) {
	if len(sh) < 2+32+1 {
		return "", ""
	}
	legacy := binary.BigEndian.Uint16(sh[0:2])
	version := legacy
	p := 2 + 32
	sidLen := int(sh[p])
	p += 1 + sidLen + 2 + 1 // session id, cipher suite, compression
	if p+2 <= len(sh) {
		extLen := int(binary.BigEndian.Uint16(sh[p : p+2]))
		p += 2
		end := min(p+extLen, len(sh))
		for p+4 <= end {
			typ := binary.BigEndian.Uint16(sh[p : p+2])
			l := int(binary.BigEndian.Uint16(sh[p+2 : p+4]))
			p += 4
			if typ == 0x002b && l == 2 && p+2 <= end { // supported_versions
				version = binary.BigEndian.Uint16(sh[p : p+2])
			}
			p += l
		}
	}
	return versionName(version), ""
}

func versionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

var alertNames = map[byte]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
	44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
	47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
	51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
	80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	113: "bad_certificate_status_response", 115: "unknown_psk_identity",
	116: "certificate_required", 120: "no_application_protocol",
}

func alertName(d byte) string {
	if n, ok := alertNames[d]; ok {
		return fmt.Sprintf("%s(%d)", n, d)
	}
	return fmt.Sprintf("alert(%d)", d)
}
