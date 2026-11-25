package handshakes

import "github.com/anemon-ai/ghostwire/handshakes/mssql"

func init() {
	mssql.RegisterHandshake()
}

