package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/mysql"

func init() {
	mysql.RegisterHandshake()
}

