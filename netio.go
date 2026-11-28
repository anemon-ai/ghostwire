// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/afpacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Packet I/O on Linux AF_PACKET sockets, in pure Go (no libpcap, no cgo):
// a memory-mapped TPACKET_V3 ring for capture, a raw socket for sending.

var (
	sendFD      int = -1
	sendIfindex int
)

// openSender opens the raw socket every crafted frame is written to. With
// protocol 0 it receives nothing.
func openSender(dev string) error {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return fmt.Errorf("interface %s: %w", dev, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return fmt.Errorf("raw socket (needs CAP_NET_RAW): %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("binding raw socket to %s: %w", dev, err)
	}
	sendFD, sendIfindex = fd, ifi.Index
	return nil
}

// writeFrame sends one Ethernet frame (destination MAC in its first 6 bytes).
func writeFrame(frame []byte) error {
	if sendFD < 0 {
		return errors.New("sender not open")
	}
	if len(frame) < 14 {
		return errors.New("short frame")
	}
	sa := &unix.SockaddrLinklayer{Ifindex: sendIfindex, Halen: 6}
	copy(sa.Addr[:6], frame[:6])
	for {
		err := unix.Sendto(sendFD, frame, 0, sa)
		if err == unix.EINTR {
			continue
		}
		if err == unix.ENOBUFS || err == unix.EAGAIN {
			// transmit queue full: wait briefly once, then report
			time.Sleep(100 * time.Microsecond)
			if err = unix.Sendto(sendFD, frame, 0, sa); err == nil {
				return nil
			}
		}
		return err
	}
}

// captureFilter returns the classic BPF program for the capture ring: inbound
// TCP (IPv4 without fragments, IPv6 without extension headers) that is not a
// pure SYN (LZR's filter), optionally only to our own address.
func captureFilter(dst net.IP) ([]bpf.RawInstruction, error) {
	var prog []bpf.Instruction
	type fix struct {
		at    int
		label string
		true_ bool
	}
	var fixes []fix
	labels := map[string]int{}
	emit := func(i bpf.Instruction) { prog = append(prog, i) }
	// jump: compare A with val; on match go to onTrue (label or "" = next),
	// otherwise to onFalse
	jump := func(cond bpf.JumpTest, val uint32, onTrue, onFalse string) {
		fixes = append(fixes, fix{len(prog), onTrue, true}, fix{len(prog), onFalse, false})
		emit(bpf.JumpIf{Cond: cond, Val: val})
	}
	label := func(name string) { labels[name] = len(prog) }

	emit(bpf.LoadExtension{Num: bpf.ExtType})
	jump(bpf.JumpEqual, unix.PACKET_OUTGOING, "reject", "")
	emit(bpf.LoadAbsolute{Off: 12, Size: 2})
	jump(bpf.JumpEqual, 0x0800, "v4", "")
	jump(bpf.JumpEqual, 0x86dd, "v6", "reject")

	label("v4")
	emit(bpf.LoadAbsolute{Off: 23, Size: 1})
	jump(bpf.JumpEqual, 6, "", "reject")
	emit(bpf.LoadAbsolute{Off: 20, Size: 2})
	jump(bpf.JumpBitsSet, 0x1fff, "reject", "")
	if d := dst.To4(); dst != nil && d != nil {
		emit(bpf.LoadAbsolute{Off: 30, Size: 4})
		jump(bpf.JumpEqual, uint32(d[0])<<24|uint32(d[1])<<16|uint32(d[2])<<8|uint32(d[3]), "", "reject")
	}
	emit(bpf.LoadMemShift{Off: 14})
	emit(bpf.LoadIndirect{Off: 14 + 13, Size: 1})
	jump(bpf.JumpEqual, 0x02, "reject", "accept")

	label("v6")
	emit(bpf.LoadAbsolute{Off: 20, Size: 1})
	jump(bpf.JumpEqual, 6, "", "reject")
	if dst != nil && dst.To4() == nil && len(dst) == net.IPv6len {
		for i := 0; i < 4; i++ {
			w := uint32(dst[4*i])<<24 | uint32(dst[4*i+1])<<16 | uint32(dst[4*i+2])<<8 | uint32(dst[4*i+3])
			emit(bpf.LoadAbsolute{Off: uint32(38 + 4*i), Size: 4})
			jump(bpf.JumpEqual, w, "", "reject")
		}
	}
	emit(bpf.LoadAbsolute{Off: 14 + 40 + 13, Size: 1})
	jump(bpf.JumpEqual, 0x02, "reject", "accept")

	label("accept")
	emit(bpf.RetConstant{Val: 1 << 18})
	label("reject")
	emit(bpf.RetConstant{Val: 0})

	for _, f := range fixes {
		target := f.at + 1
		if f.label != "" {
			t, ok := labels[f.label]
			if !ok {
				return nil, fmt.Errorf("bpf: no label %q", f.label)
			}
			target = t
		}
		skip := target - f.at - 1
		if skip < 0 || skip > 255 {
			return nil, fmt.Errorf("bpf: jump out of range")
		}
		j := prog[f.at].(bpf.JumpIf)
		if f.true_ {
			j.SkipTrue = uint8(skip)
		} else {
			j.SkipFalse = uint8(skip)
		}
		prog[f.at] = j
	}
	return bpf.Assemble(prog)
}

// openCapture opens the capture ring on dev with the filter for dst.
func openCapture(dev string, dst net.IP) (*afpacket.TPacket, error) {
	tp, err := afpacket.NewTPacket(
		afpacket.OptInterface(dev),
		afpacket.OptTPacketVersion(afpacket.TPacketVersion3),
		afpacket.OptFrameSize(1<<16),
		afpacket.OptBlockSize(1<<20),
		afpacket.OptNumBlocks(8),
		afpacket.OptBlockTimeout(5*time.Millisecond),
		afpacket.OptPollTimeout(100*time.Millisecond),
	)
	if err != nil {
		return nil, fmt.Errorf("capture on %s (needs CAP_NET_RAW): %w", dev, err)
	}
	prog, err := captureFilter(dst)
	if err != nil {
		tp.Close()
		return nil, err
	}
	if err := tp.SetBPF(prog); err != nil {
		tp.Close()
		return nil, fmt.Errorf("capture filter: %w", err)
	}
	return tp, nil
}

// decoder turns captured frames into packets without allocating gopacket
// objects (one DecodingLayerParser per goroutine).
type decoder struct {
	eth     layers.Ethernet
	ip4     layers.IPv4
	ip6     layers.IPv6
	tcp     layers.TCP
	payload gopacket.Payload
	parser  *gopacket.DecodingLayerParser
	decoded []gopacket.LayerType
}

func newDecoder() *decoder {
	d := &decoder{}
	d.parser = gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &d.eth, &d.ip4, &d.ip6, &d.tcp, &d.payload)
	d.parser.IgnoreUnsupported = true
	d.decoded = make([]gopacket.LayerType, 0, 4)
	return d
}

// decode returns the packet in frame, or nil when it is not TCP over IP.
func (d *decoder) decode(frame []byte) *packet_metadata {
	if err := d.parser.DecodeLayers(frame, &d.decoded); err != nil && len(d.decoded) == 0 {
		return nil
	}
	var v4, v6, tcp bool
	for _, t := range d.decoded {
		switch t {
		case layers.LayerTypeIPv4:
			v4 = true
		case layers.LayerTypeIPv6:
			v6 = true
		case layers.LayerTypeTCP:
			tcp = true
		}
	}
	if !tcp {
		return nil
	}
	if v6 {
		return ReadLayersIPv6(&d.ip6, &d.tcp, &d.eth)
	}
	if v4 {
		return ReadLayers(&d.ip4, &d.tcp, &d.eth)
	}
	return nil
}
