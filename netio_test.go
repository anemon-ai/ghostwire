// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"net"
	"sync"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/net/bpf"
)

func TestFIFO(t *testing.T) {
	q := NewFIFO()
	const n = 100000
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			p, ok := q.Pop()
			if !ok || p.Seqnum != i {
				t.Errorf("pop %d: got %v %v", i, p, ok)
				return
			}
		}
	}()
	for i := 0; i < n; i++ {
		q.Push(&packet_metadata{Seqnum: i})
	}
	wg.Wait()
	if q.Len() != 0 {
		t.Fatalf("Len = %d", q.Len())
	}
	q.Push(&packet_metadata{})
	q.Close()
	if _, ok := q.Pop(); !ok {
		t.Fatal("pending item lost on close")
	}
	if _, ok := q.Pop(); ok {
		t.Fatal("Pop after close and drain should report false")
	}
}

func frame(t *testing.T, v6 bool, src, dst string, flags func(*layers.TCP), frag bool) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 443, DstPort: 40000, Seq: 1, Window: 1000}
	flags(tcp)
	var ls []gopacket.SerializableLayer
	if v6 {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
		tcp.SetNetworkLayerForChecksum(ip)
		ls = []gopacket.SerializableLayer{eth, ip, tcp}
	} else {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4(),
			Options: []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 0}}}
		if frag {
			ip.FragOffset = 10
		}
		tcp.SetNetworkLayerForChecksum(ip)
		ls = []gopacket.SerializableLayer{eth, ip, tcp}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCaptureFilter(t *testing.T) {
	synack := func(c *layers.TCP) { c.SYN, c.ACK = true, true }
	syn := func(c *layers.TCP) { c.SYN = true }
	rst := func(c *layers.TCP) { c.RST, c.ACK = true, true }
	psh := func(c *layers.TCP) { c.PSH, c.ACK = true, true }
	cases := []struct {
		name   string
		dst    string
		v6     bool
		to     string
		flags  func(*layers.TCP)
		frag   bool
		accept bool
	}{
		{"v4 synack", "", false, "10.0.0.2", synack, false, true},
		{"v4 rst", "", false, "10.0.0.2", rst, false, true},
		{"v4 data, IP options", "", false, "10.0.0.2", psh, false, true},
		{"v4 pure syn", "", false, "10.0.0.2", syn, false, false},
		{"v4 fragment", "", false, "10.0.0.2", synack, true, false},
		{"v4 to us", "10.0.0.2", false, "10.0.0.2", synack, false, true},
		{"v4 not to us", "10.0.0.2", false, "10.0.0.9", synack, false, false},
		{"v6 synack", "", true, "fd00::2", synack, false, true},
		{"v6 pure syn", "", true, "fd00::2", syn, false, false},
		{"v6 to us", "fd00::2", true, "fd00::2", psh, false, true},
		{"v6 not to us", "fd00::2", true, "fd00::3", psh, false, false},
	}
	for _, c := range cases {
		var dst net.IP
		if c.dst != "" {
			dst = net.ParseIP(c.dst)
		}
		raw, err := captureFilter(dst)
		if err != nil {
			t.Fatal(err)
		}
		// the VM does not run extensions: skip the leading packet-type check
		prog, _ := bpf.Disassemble(raw)
		vm, err := bpf.NewVM(prog[2:])
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		src := "10.0.0.1"
		if c.v6 {
			src = "fd00::1"
		}
		n, err := vm.Run(frame(t, c.v6, src, c.to, c.flags, c.frag))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.accept {
			t.Errorf("%s: accepted=%v, want %v", c.name, n > 0, c.accept)
		}
	}
}

func TestDecoder(t *testing.T) {
	d := newDecoder()
	f := frame(t, false, "192.0.2.7", "10.0.0.2", func(c *layers.TCP) { c.SYN, c.ACK = true, true }, false)
	p := d.decode(f)
	if p == nil || p.Saddr != "192.0.2.7" || p.Sport != 443 || !p.SYN || !p.ACK {
		t.Fatalf("decoded %+v", p)
	}
	f6 := frame(t, true, "fd00::7", "fd00::2", func(c *layers.TCP) { c.RST = true }, false)
	if p := d.decode(f6); p == nil || p.Saddr != "fd00::7" || !p.RST {
		t.Fatalf("decoded v6 %+v", p)
	}
	if d.decode([]byte{1, 2, 3}) != nil {
		t.Fatal("garbage decoded")
	}
}
