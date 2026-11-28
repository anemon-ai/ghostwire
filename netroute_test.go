// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDefaultRoutes4(t *testing.T) {
	const proc = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth1	00000000	FE01A8C0	0003	0	0	200	00000000	0	0	0
eth0	00000000	01631FAC	0003	0	0	100	00000000	0	0	0
eth0	00631FAC	00000000	0001	0	0	0	00FFFFFF	0	0	0
`
	rs := defaultRoutes4(strings.NewReader(proc))
	if len(rs) != 2 {
		t.Fatalf("routes %+v", rs)
	}
	r, ok := pickRoute(rs, "")
	if !ok || r.iface != "eth0" || !r.gateway.Equal(net.ParseIP("172.31.99.1")) {
		t.Fatalf("picked %+v", r)
	}
	r, ok = pickRoute(rs, "eth1")
	if !ok || !r.gateway.Equal(net.ParseIP("192.168.1.254")) {
		t.Fatalf("picked on eth1 %+v", r)
	}
	if _, ok := pickRoute(rs, "eth9"); ok {
		t.Fatal("route on unknown interface")
	}
}

func TestDefaultRoutes6(t *testing.T) {
	z := strings.Repeat("0", 32)
	proc := z + " 00 " + z + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n" +
		z + " 00 " + z + " 00 " + z + " ffffffff 00000001 00000000 00200200 lo\n" +
		"fd000000000000000000000000000000 40 " + z + " 00 " + z + " 00000100 00000001 00000000 00000001 eth0\n"
	rs := defaultRoutes6(strings.NewReader(proc))
	if len(rs) != 1 || rs[0].iface != "eth0" || !rs[0].gateway.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("routes %+v", rs)
	}
}

func TestParseNeighbours(t *testing.T) {
	attr := func(typ uint16, v []byte) []byte {
		b := make([]byte, 4, 4+len(v)+3)
		binary.NativeEndian.PutUint16(b[0:], uint16(4+len(v)))
		binary.NativeEndian.PutUint16(b[2:], typ)
		b = append(b, v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	nd := make([]byte, unix.SizeofNdMsg)
	nd[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(nd[4:], 7)
	binary.NativeEndian.PutUint16(nd[8:], unix.NUD_REACHABLE)
	body := append(nd, attr(unix.NDA_DST, []byte{172, 31, 99, 1})...)
	body = append(body, attr(unix.NDA_LLADDR, []byte{2, 66, 1, 2, 3, 4})...)
	msg := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(msg[0:], uint32(unix.SizeofNlMsghdr+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], unix.RTM_NEWNEIGH)
	msg = append(msg, body...)
	ns, err := parseNeighbours(msg)
	if err != nil || len(ns) != 1 {
		t.Fatalf("%v %+v", err, ns)
	}
	n := ns[0]
	if n.ifindex != 7 || !n.ip.Equal(net.ParseIP("172.31.99.1")) || n.mac.String() != "02:42:01:02:03:04" || n.state != unix.NUD_REACHABLE {
		t.Fatalf("parsed %+v", n)
	}
}
