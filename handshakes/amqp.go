package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/amqp"

func init() {
	amqp.RegisterHandshake()
}

