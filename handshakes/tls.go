package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/tls"

func init() {
	tls.RegisterHandshake()
}

