package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/modbus"

func init() {
	modbus.RegisterHandshake()
}

