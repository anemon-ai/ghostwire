package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/postgres"

func init() {
	postgres.RegisterHandshake()
}

