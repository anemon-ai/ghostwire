/*
Copyright 2020 The Board of Trustees of The Leland Stanford Junior University

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
// Modified by Anemon (2026): see NOTICE. Changes in this file: Target and
// TargetHandshake, SNIFor; one name per reply, chosen in a fixed order
// (decisive replies, the probe sent, the requested probes, LZR's pairs, a
// priority list), never joined names.

package ghostwire

import (
	"slices"
	"sync"
)

var (
	handshakes     map[string]Handshake
	handshakeKeys  []string
	fingerprintMap map[string]int
	fingerprintMu  sync.Mutex
)

type Handshake interface {

	//get Data to send in first packet
	GetData(dst string) []byte
	//verify the protocol from response
	Verify(data string) string
}

// Target is what a probe may need to know about its target.
type Target struct {
	IP       string
	Port     int
	Hostname string // from the input, "" when not given
}

// TargetHandshake is implemented by probes whose payload depends on the
// target beyond its address (the TLS probe: SNI).
type TargetHandshake interface {
	GetDataFor(t Target) []byte
}

// SNIFor returns the name to send as TLS SNI: the target's hostname, else the
// -sni option, else "" (no SNI).
func SNIFor(t Target) string {
	if t.Hostname != "" {
		return t.Hostname
	}
	return SNI()
}

func AddHandshake(name string, h Handshake) {

	handshakes[name] = h
	handshakeKeys = append(handshakeKeys, name)
	slices.Sort(handshakeKeys)

}

func GetHandshake(name string) (Handshake, bool) {
	h, ok := handshakes[name]
	return h, ok
}

// DecisiveHandshake is implemented by probes whose protocol has a reply
// format no other protocol produces, even when it echoes the client's text
// (Redis's error lines): such a reply is named after that protocol outright.
type DecisiveHandshake interface {
	Decisive(data string) bool
}

// rank orders protocols for replies claimed by several rules when neither
// the probe sent, the requested probes nor LZR's pairs decide: specific
// before generic.
var rank = []string{
	"kubernetes", "ipp", "redis", "mongodb", "mysql", "postgres", "mssql", "oracle",
	"rdp", "siemens", "smb", "x11", "vnc", "mqtt", "amqp", "modbus", "dnp3", "fox",
	"ipmi", "pptp", "bgp", "rtsp", "memcached_ascii", "memcached_binary",
	"imap", "pop3", "smtp", "ftp", "telnet", "tls", "http", "ssh", "dns",
}

// lzrPairs are LZR's tie-break rules, kept as they were.
func lzrPairs(has func(string) bool) string {
	switch {
	case has("smtp") && has("ftp"):
		return "smtp-ftp" // a bare 220 banner: either
	case has("telnet") && has("bgp"):
		return "bgp"
	case has("smtp"):
		return "smtp"
	case has("ipp"):
		return "ipp"
	case has("kubernetes"):
		return "kubernetes"
	case has("dns") && has("http"):
		return "http"
	case has("ssh") && has("http"):
		return "http"
	case has("ftp") && has("http"):
		return "http"
	case has("ftp") && has("ssh"):
		return "ssh"
	case has("tls") && has("http"):
		return "tls"
	}
	return ""
}

// Fingerprint names the protocol of a reply to the probe sent (its name, ""
// when unknown): "unknown" when no rule claims it, otherwise exactly one name.
func Fingerprint(data, sent string) string {
	for _, name := range handshakeKeys {
		if d, ok := handshakes[name].(DecisiveHandshake); ok && d.Decisive(data) {
			return name
		}
	}
	claims := map[string]bool{}
	for _, name := range handshakeKeys {
		if v := handshakes[name].Verify(data); v != "" {
			claims[v] = true
		}
	}
	switch len(claims) {
	case 0:
		return "unknown"
	case 1:
		for v := range claims {
			return v
		}
	}
	// the probe sent, when its own rule claims the reply
	if h, ok := handshakes[sent]; ok {
		if v := h.Verify(data); v != "" {
			return v
		}
	}
	// the requested probes, in order (or -priorityFingerprint)
	for _, name := range GetAllHandshakes() {
		if claims[name] {
			return name
		}
	}
	if v := lzrPairs(func(n string) bool { return claims[n] }); v != "" {
		return v
	}
	for _, name := range rank {
		if claims[name] {
			return name
		}
	}
	names := make([]string, 0, len(claims))
	for v := range claims {
		names = append(names, v)
	}
	slices.Sort(names)
	return names[0]
}

func fingerprintResponse(data, sent string) string {
	fingerprint := Fingerprint(data, sent)
	fingerprintMu.Lock()
	fingerprintMap[fingerprint] += 1
	fingerprintMu.Unlock()
	return fingerprint
}

func GetFingerprints() map[string]int {
	return fingerprintMap
}

func init() {
	handshakes = make(map[string]Handshake)
	handshakeKeys = make([]string, 0)
	fingerprintMap = make(map[string]int)
}
