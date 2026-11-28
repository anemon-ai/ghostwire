package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/tlslegacy"

func init() {
	tlslegacy.RegisterHandshake()
}
