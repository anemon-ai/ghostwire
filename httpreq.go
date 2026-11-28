// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"strconv"
	"strings"
)

// DefaultUserAgent is the HTTP User-Agent of the HTTP-based probes when
// -userAgent is not set: current stable Chrome on Windows, in Chrome's reduced
// User-Agent format. Update it with Chrome's major releases.
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"

// UserAgent returns -userAgent, or DefaultUserAgent.
func UserAgent() string {
	if userAgent == nil || *userAgent == "" {
		return DefaultUserAgent
	}
	return *userAgent
}

// HostHeader returns the Host header value for a target: its hostname when
// the input gives one, else its address (IPv6 in brackets, RFC 7230).
func HostHeader(t Target) string {
	if t.Hostname != "" {
		return t.Hostname
	}
	if strings.Contains(t.IP, ":") {
		return "[" + t.IP + "]"
	}
	return t.IP
}

// HTTPRequest builds an HTTP/1.1 request without a body, headers in the
// order LZR's probes sent them (Host first, then sorted).
func HTTPRequest(method, path string, t Target, extra ...[2]string) []byte {
	return HTTPRequestBody(method, path, t, nil, extra...)
}

// HTTPRequestBody builds an HTTP/1.1 request; with a body, Content-Length
// follows the extra headers.
func HTTPRequestBody(method, path string, t Target, body []byte, extra ...[2]string) []byte {
	var b strings.Builder
	b.WriteString(method + " " + path + " HTTP/1.1\r\n")
	b.WriteString("Host: " + HostHeader(t) + "\r\n")
	b.WriteString("Accept: */*\r\n")
	b.WriteString("Accept-Encoding: gzip\r\n")
	for _, h := range extra {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	if body != nil {
		b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	b.WriteString("User-Agent: " + UserAgent() + "\r\n\r\n")
	b.Write(body)
	return []byte(b.String())
}
