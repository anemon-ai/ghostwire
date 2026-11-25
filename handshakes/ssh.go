package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/ssh"

func init() {
	ssh.RegisterHandshake()
}

