package main

import (
	"github.com/anemon-ai/ghostwire/bin"
	_ "github.com/anemon-ai/ghostwire/handshakes"
)

// main wraps the "true" main, bin.LZRMain()
// after importing all handshake modules
func main() {
	bin.LZRMain()
}
