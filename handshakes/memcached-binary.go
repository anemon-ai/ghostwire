package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/memcached_binary"

func init() {
	memcached_binary.RegisterHandshake()
}

