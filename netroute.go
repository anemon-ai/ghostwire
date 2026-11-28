// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package ghostwire

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Detection of the sending interface, source IP and gateway MAC, so that
// -sendInterface, -sourceIP and -gatewayMac are only needed to override.

type route struct {
	iface   string
	gateway net.IP // nil when the default route is on-link
	metric  uint64
}

// defaultRoutes4 parses /proc/net/route and returns the IPv4 default routes.
func defaultRoutes4(r io.Reader) []route {
	var out []route
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[0] == "Iface" || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		metric, err3 := strconv.ParseUint(f[6], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || flags&unix.RTF_UP == 0 {
			continue
		}
		rt := route{iface: f[0], metric: metric}
		if gw != 0 {
			ip := make(net.IP, 4)
			binary.LittleEndian.PutUint32(ip, uint32(gw))
			rt.gateway = ip
		}
		out = append(out, rt)
	}
	return out
}

// defaultRoutes6 parses /proc/net/ipv6_route and returns the IPv6 default
// routes.
func defaultRoutes6(r io.Reader) []route {
	var out []route
	sc := bufio.NewScanner(r)
	zero := strings.Repeat("0", 32)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[0] != zero || f[1] != "00" || f[9] == "lo" {
			continue
		}
		metric, err1 := strconv.ParseUint(f[5], 16, 32)
		flags, err2 := strconv.ParseUint(f[8], 16, 32)
		if err1 != nil || err2 != nil || flags&unix.RTF_UP == 0 || flags&unix.RTF_REJECT != 0 {
			continue
		}
		rt := route{iface: f[9], metric: metric}
		if f[4] != zero {
			if b, err := hex.DecodeString(f[4]); err == nil && len(b) == 16 {
				rt.gateway = net.IP(b)
			}
		}
		out = append(out, rt)
	}
	return out
}

// pickRoute returns the lowest-metric default route, on iface when given.
func pickRoute(routes []route, iface string) (route, bool) {
	var best route
	found := false
	for _, r := range routes {
		if iface != "" && r.iface != iface {
			continue
		}
		if !found || r.metric < best.metric {
			best, found = r, true
		}
	}
	return best, found
}

// interfaceAddr returns the first IPv4 address of iface, or with v6 its first
// global unicast IPv6 address.
func interfaceAddr(iface string, v6 bool) (net.IP, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if !v6 && n.IP.To4() != nil {
			return n.IP.To4(), nil
		}
		if v6 && n.IP.To4() == nil && n.IP.IsGlobalUnicast() {
			return n.IP, nil
		}
	}
	return nil, fmt.Errorf("no %s address on %s", map[bool]string{false: "IPv4", true: "global IPv6"}[v6], iface)
}

// neighbour is one entry of the kernel neighbour (ARP / NDP) table.
type neighbour struct {
	ifindex int
	ip      net.IP
	mac     net.HardwareAddr
	state   uint16
}

// parseNeighbours decodes an RTM_GETNEIGH dump.
func parseNeighbours(rib []byte) ([]neighbour, error) {
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	var out []neighbour
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg {
			continue
		}
		d := m.Data
		n := neighbour{
			ifindex: int(int32(binary.NativeEndian.Uint32(d[4:8]))),
			state:   binary.NativeEndian.Uint16(d[8:10]),
		}
		a := d[unix.SizeofNdMsg:]
		for len(a) >= 4 {
			l := int(binary.NativeEndian.Uint16(a[0:2]))
			t := binary.NativeEndian.Uint16(a[2:4])
			if l < 4 || l > len(a) {
				break
			}
			v := a[4:l]
			switch t {
			case unix.NDA_DST:
				n.ip = append(net.IP(nil), v...)
			case unix.NDA_LLADDR:
				n.mac = append(net.HardwareAddr(nil), v...)
			}
			a = a[min((l+3)&^3, len(a)):]
		}
		out = append(out, n)
	}
	return out, nil
}

// lookupNeighbour returns the MAC the kernel holds for ip on ifindex.
func lookupNeighbour(ip net.IP, ifindex int) (net.HardwareAddr, bool) {
	family := unix.AF_INET
	if ip.To4() == nil {
		family = unix.AF_INET6
	}
	rib, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, family)
	if err != nil {
		return nil, false
	}
	ns, err := parseNeighbours(rib)
	if err != nil {
		return nil, false
	}
	for _, n := range ns {
		if n.ifindex == ifindex && n.ip.Equal(ip) && len(n.mac) == 6 &&
			n.state&(unix.NUD_INCOMPLETE|unix.NUD_FAILED) == 0 {
			return n.mac, true
		}
	}
	return nil, false
}

// resolveMAC returns the gateway's MAC, asking the kernel to resolve it (one
// empty UDP datagram to the discard port) when it is not in the table yet.
func resolveMAC(gw net.IP, iface string) (net.HardwareAddr, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	if mac, ok := lookupNeighbour(gw, ifi.Index); ok {
		return mac, nil
	}
	if c, err := net.Dial("udp", net.JoinHostPort(gw.String(), "9")); err == nil {
		c.Write(nil)
		c.Close()
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		if mac, ok := lookupNeighbour(gw, ifi.Index); ok {
			return mac, nil
		}
	}
	return nil, fmt.Errorf("gateway %s did not resolve on %s", gw, iface)
}

// detectNetwork fills in -sendInterface always, and -sourceIP and
// -gatewayMac when Ghostwire sends the SYNs itself, unless they were given.
func detectNetwork() error {
	v6 := IPv6Enabled()
	var routes []route
	path := "/proc/net/route"
	if v6 {
		path = "/proc/net/ipv6_route"
	}
	if f, err := os.Open(path); err == nil {
		if v6 {
			routes = defaultRoutes6(f)
		} else {
			routes = defaultRoutes4(f)
		}
		f.Close()
	}
	rt, haveRoute := pickRoute(routes, *device)

	if *device == "" {
		if !haveRoute {
			return errors.New("no default route: set -sendInterface")
		}
		*device = rt.iface
		fmt.Fprintln(os.Stderr, "++Using Sending Interface:", *device, "(detected)")
	} else {
		fmt.Fprintln(os.Stderr, "++Using Sending Interface:", *device)
	}
	if !*sendSYNs {
		return nil // ZMap opened the connections; the gateway MAC is learned from replies
	}

	if *sourceIP == "" {
		ip, err := interfaceAddr(*device, v6)
		if err != nil {
			return fmt.Errorf("%v: set -sourceIP", err)
		}
		*sourceIP = ip.String()
		fmt.Fprintln(os.Stderr, "++Using SourceIP:", *sourceIP, "(detected)")
	} else {
		fmt.Fprintln(os.Stderr, "++Using SourceIP:", *sourceIP)
	}

	if *mac == "" {
		if !haveRoute || rt.gateway == nil {
			return fmt.Errorf("no gateway on %s: set -gatewayMac", *device)
		}
		hw, err := resolveMAC(rt.gateway, *device)
		if err != nil {
			return fmt.Errorf("%v: set -gatewayMac", err)
		}
		*mac = hw.String()
		fmt.Fprintln(os.Stderr, "++Using Gateway Mac:", *mac, "(detected, gateway", rt.gateway.String()+")")
	} else {
		fmt.Fprintln(os.Stderr, "++Using Gateway Mac:", *mac)
	}
	return nil
}
