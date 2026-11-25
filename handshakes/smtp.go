package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/smtp"

func init() {
	smtp.RegisterHandshake()
}

