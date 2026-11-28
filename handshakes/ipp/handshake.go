// Modified by Anemon (2026): see NOTICE. Changes in this file: Host and User-Agent from the target and -userAgent; a Get-Printer-Attributes request with its body and Content-Length, sent to / (LZR sent no body, and servers waited for one); a 200 response of type application/ipp recognised.

package ipp

import (
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/anemon-ai/ghostwire"
)

type HandshakeMod struct {
}

func (h *HandshakeMod) GetData(dst string) []byte {
	return h.GetDataFor(ghostwire.Target{IP: dst, Port: 631})
}

func (h *HandshakeMod) GetDataFor(t ghostwire.Target) []byte {
	port := t.Port
	if port == 0 {
		port = 631
	}
	uri := "ipp://" + ghostwire.HostHeader(t) + ":" + strconv.Itoa(port) + "/"
	return ghostwire.HTTPRequestBody("POST", "/", t, getPrinterAttributes(uri), [2]string{"Content-Type", "application/ipp"})
}

// getPrinterAttributes is an IPP/1.1 Get-Printer-Attributes request (RFC
// 8011): request ID 1, operation attributes charset, natural language and
// printer URI.
func getPrinterAttributes(uri string) []byte {
	b := []byte{0x01, 0x01, 0x00, 0x0b, 0, 0, 0, 1, 0x01}
	attr := func(tag byte, name, value string) {
		b = append(b, tag)
		b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
		b = append(b, name...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
		b = append(b, value...)
	}
	attr(0x47, "attributes-charset", "utf-8")
	attr(0x48, "attributes-natural-language", "en")
	attr(0x45, "printer-uri", uri)
	return append(b, 0x03)
}

// Verify recognises an IPP answer: a 200 response of type application/ipp
// (the IPP body often comes in a later segment), or LZR's rule on the body.
func (h *HandshakeMod) Verify(data string) string {
	if strings.HasPrefix(data, "HTTP/1.") && strings.Contains(data[:min(len(data), 16)], " 200 ") &&
		strings.Contains(strings.ToLower(data), "\r\ncontent-type: application/ipp") {
		return "ipp"
	}
	if strings.Contains(data, "ipp") &&
		strings.Contains(data, "200 OK") {

		if strings.Contains(data, "attributes-charset") ||
			strings.Contains(data, "print") {
			return "ipp"
		}
	}
	return ""

}

func RegisterHandshake() {
	var h HandshakeMod
	ghostwire.AddHandshake("ipp", &h)
}
