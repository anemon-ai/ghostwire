package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/memcached_ascii"

func init() {
	memcached_ascii.RegisterHandshake()
}

