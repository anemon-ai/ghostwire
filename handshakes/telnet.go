package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/telnet"

func init() {
	telnet.RegisterHandshake()
}

