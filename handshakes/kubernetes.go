package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/kubernetes"

func init() {
	kubernetes.RegisterHandshake()
}

