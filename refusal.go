// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import "strings"

// refusals are replies a server sends when it turns a connection away. They
// name the protocol (the job of identification) even though no session
// follows; the reason is recorded in the output field "refused".
var refusals = []struct {
	text   string // the whole reply, without surrounding white space
	proto  string
	reason string
}{
	{"Exceeded MaxStartups", "ssh", "maxstartups"}, // OpenSSH: too many unauthenticated connections
	{"Not allowed at this time", "ssh", "penalty"}, // OpenSSH: per-source penalty
}

// Refusal reports the protocol and reason of a refusal reply, or "", "".
func Refusal(data string) (proto string, reason string) {
	t := strings.TrimSpace(data)
	for _, r := range refusals {
		if t == r.text {
			return r.proto, r.reason
		}
	}
	return "", ""
}
