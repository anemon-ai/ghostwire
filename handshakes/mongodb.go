package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/mongodb"

func init() {
    mongodb.RegisterHandshake()
}

