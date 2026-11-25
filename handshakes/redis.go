package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/redis"

func init() {
	redis.RegisterHandshake()
}

