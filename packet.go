/*
Copyright 2020 The Board of Trustees of The Leland Stanford Junior University

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package ghostwire

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var (
	ACK     string = "ack"
	SYN_ACK string = "sa"
	WINDOW  string = "window" // zero-window SYN-ACK acknowledged, waiting for the window to open
	DATA    string = "data"
)

type packet_metadata struct {
	Smac    string `json:"-"`
	Dmac    string `json:"-"`
	Saddr   string `json:"saddr"`
	Daddr   string `json:"daddr"`
	Sport   int    `json:"sport"`
	Dport   int    `json:"dport"`
	Seqnum  int    `json:"seqnum"`
	Acknum  int    `json:"acknum"`
	Window  int    `json:"window"`
	TTL     uint8  `json:"ttl"`
	Counter int

	ACK     bool
	ACKed   bool
	SYN     bool
	RST     bool
	FIN     bool
	PUSH    bool
	ValFail bool `json:"-"`

	HandshakeNum   int
	Fingerprint    string `json:"fingerprint,omitempty"`
	Timestamp      time.Time
	LZRResponseL   int    `json:"-"`
	ExpectedRToLZR string `json:"expectedRToLZR,omitempty"`
	Data           string `json:"data,omitempty"`
	DataB64        string `json:"data_b64,omitempty"`    // exact reply bytes, base64 (data is lossy for binary replies)
	Hostname       string `json:"hostname,omitempty"`    // from the input; sent as TLS SNI
	TLSVersion     string `json:"tls_version,omitempty"` // version the server chose (ServerHello)
	TLSAlert       string `json:"tls_alert,omitempty"`   // alert the server answered with
	Refused        string `json:"refused,omitempty"`     // the reply was a refusal; reason (see refusal.go)
	Processing     bool   `json:"-"`
	HyperACKtive   bool   `json:"ackingFirewall,omitempty"`
}

func ReadLayersIPv6(ip *layers.IPv6, tcp *layers.TCP, eth *layers.Ethernet) *packet_metadata {
	packet := &packet_metadata{
		Smac:         eth.SrcMAC.String(),
		Dmac:         eth.DstMAC.String(),
		Saddr:        ip.SrcIP.String(),
		Daddr:        ip.DstIP.String(),
		TTL:          ip.HopLimit,
		Sport:        int(tcp.SrcPort),
		Dport:        int(tcp.DstPort),
		Seqnum:       int(tcp.Seq),
		Acknum:       int(tcp.Ack),
		Window:       int(tcp.Window),
		ACK:          tcp.ACK,
		SYN:          tcp.SYN,
		RST:          tcp.RST,
		FIN:          tcp.FIN,
		PUSH:         tcp.PSH,
		Data:         string(tcp.Payload),
		Timestamp:    time.Now(),
		Counter:      0,
		Processing:   true,
		HandshakeNum: 0,
	}
	if IPv6Enabled() {
		packet.Saddr = Explode(ip.SrcIP)
		packet.Daddr = Explode(ip.DstIP)
	}
	return packet
}

func ReadLayers(ip *layers.IPv4, tcp *layers.TCP, eth *layers.Ethernet) *packet_metadata {
	packet := &packet_metadata{
		Smac:         eth.SrcMAC.String(),
		Dmac:         eth.DstMAC.String(),
		Saddr:        ip.SrcIP.String(),
		Daddr:        ip.DstIP.String(),
		TTL:          ip.TTL,
		Sport:        int(tcp.SrcPort),
		Dport:        int(tcp.DstPort),
		Seqnum:       int(tcp.Seq),
		Acknum:       int(tcp.Ack),
		Window:       int(tcp.Window),
		ACK:          tcp.ACK,
		SYN:          tcp.SYN,
		RST:          tcp.RST,
		FIN:          tcp.FIN,
		PUSH:         tcp.PSH,
		Data:         string(tcp.Payload),
		Timestamp:    time.Now(),
		Counter:      0,
		Processing:   true,
		HandshakeNum: 0,
	}
	if IPv6Enabled() {
		packet.Saddr = Explode(ip.SrcIP)
		packet.Daddr = Explode(ip.DstIP)
	}
	return packet
}

// Explode writes an IPv6 address in full form; it returns "" for anything
// that is not a 16-byte address.
func Explode(ip net.IP) string {
	if len(ip) < 16 {
		return ""
	}
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
		ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7], ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15])
}

func convertToPacketM(pkt gopacket.Packet) *packet_metadata {
	if pkt == nil {
		return nil
	}
	packet := &pkt

	tcpLayer := (*packet).Layer(layers.LayerTypeTCP)
	if tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		if IPv6Enabled() {
			ipLayer := (*packet).Layer(layers.LayerTypeIPv6)
			if ipLayer != nil {
				ip, _ := ipLayer.(*layers.IPv6)

				ethLayer := (*packet).Layer(layers.LayerTypeEthernet)
				if ethLayer != nil {
					eth, _ := ethLayer.(*layers.Ethernet)
					metapacket := ReadLayersIPv6(ip, tcp, eth)
					return metapacket
				}
			}
		} else {
			ipLayer := (*packet).Layer(layers.LayerTypeIPv4)
			if ipLayer != nil {
				ip, _ := ipLayer.(*layers.IPv4)

				ethLayer := (*packet).Layer(layers.LayerTypeEthernet)
				if ethLayer != nil {
					eth, _ := ethLayer.(*layers.Ethernet)
					metapacket := ReadLayers(ip, tcp, eth)
					return metapacket
				}
			}
		}
	}
	return nil
}

func convertFromZMapToPacket(input string) *packet_metadata {

	synack := &packet_metadata{}
	// expecting ip, sequence number, ack number, window size, sport, dport
	if err := json.Unmarshal([]byte(input), synack); err != nil {
		inputError("zmap record", input, err)
		return nil
	}
	synack.Processing = true
	synack.SYN = true
	synack.ACK = true
	return synack
}

// parseTarget reads one input line: "ip;port" (LZR's format), optionally
// followed by ";hostname" (used as the TLS SNI for that target), "ip:port"
// for IPv4, or "[ip]:port" for IPv6.
func parseTarget(line string) (string, int, string, error) {
	line = strings.TrimSpace(line)
	var host, portS, name string
	if strings.Contains(line, ";") {
		parts := strings.Split(line, ";")
		if len(parts) > 3 {
			return "", 0, "", fmt.Errorf("expected ip;port or ip;port;hostname")
		}
		host, portS = parts[0], parts[1]
		if len(parts) == 3 {
			name = strings.TrimSpace(parts[2])
			if !ValidHostname(name) {
				return "", 0, "", fmt.Errorf("not a hostname: %q", name)
			}
		}
	} else {
		h, p, err := net.SplitHostPort(line)
		if err != nil {
			return "", 0, "", fmt.Errorf("expected ip;port, ip;port;hostname, ip:port or [ip]:port: %w", err)
		}
		host, portS = h, p
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if net.ParseIP(host) == nil {
		return "", 0, "", fmt.Errorf("not an IP address: %q", host)
	}
	port, err := strconv.Atoi(strings.TrimSpace(portS))
	if err != nil || port < 1 || port > 65535 {
		return "", 0, "", fmt.Errorf("not a port: %q", portS)
	}
	return host, port, strings.ToLower(name), nil
}

// ValidHostname accepts a DNS name usable as TLS SNI: letters, digits,
// hyphens and dots, labels of 1-63 characters, at most 253 in all, and not an
// IP address (RFC 6066 forbids address literals in SNI).
func ValidHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func convertFromInputListToPacket(input string) *packet_metadata {

	t := time.Now()
	saddr, sport, hostname, err := parseTarget(input)
	if err != nil {
		inputError("target", input, err)
		return nil
	}
	if getHostMacAddr() == "" {
		log.Fatal("-gatewayMac is required with -sendSYNs")
	}
	if getSourceIP() == "" {
		log.Fatal("-sourceIP is required with -sendSYNs")
	}

	syn := &packet_metadata{
		Smac:           source_mac,
		Dmac:           getHostMacAddr(),
		Saddr:          saddr,
		Daddr:          getSourceIP(),
		Dport:          randInt(32768, 61000, t.UnixNano()),
		Sport:          sport,
		Seqnum:         randomISN(),
		Acknum:         0,
		Window:         clientWindow,
		SYN:            true,
		Timestamp:      t,
		Counter:        0,
		Processing:     true,
		HandshakeNum:   0,
		ExpectedRToLZR: SYN_ACK,
		Hostname:       hostname,
	}
	if IPv6Enabled() {
		syn.Saddr = Explode(net.ParseIP(saddr))
		syn.Daddr = Explode(net.ParseIP(getSourceIP()))
		if syn.Saddr == "" || syn.Daddr == "" {
			inputError("target", input, fmt.Errorf("not an IPv6 address"))
			return nil
		}
	}

	return syn
}

func randInt(min int, max int, cur int64) int {
	return min + int(math.Mod(float64(cur), float64(max-min)))
}

// create a packet to filter out nets like canada
func createFilterPacket(packet *packet_metadata) *packet_metadata {

	t := time.Now()
	packetFilter := &packet_metadata{
		Smac:           packet.Smac,
		Dmac:           packet.Dmac,
		Saddr:          packet.Saddr,
		Daddr:          packet.Daddr,
		Dport:          int(math.Mod(float64(packet.Dport), 65535) + 1),
		Sport:          randInt(32768, 61000, t.UnixNano()),
		Seqnum:         randomISN(),
		Acknum:         0,
		Window:         clientWindow,
		SYN:            true,
		Timestamp:      t,
		Counter:        0,
		Processing:     true,
		HandshakeNum:   0,
		HyperACKtive:   true,
		ExpectedRToLZR: SYN_ACK,
	}
	return packetFilter

}

func (packet *packet_metadata) updatePacketFlow() {

	//creating a new sourceport to send from
	//and incrementing the handshake we are trying

	newsrcprt := math.Mod(float64(packet.Dport), 65535) + 1
	packet.Dport = int(newsrcprt)
	packet.HandshakeNum += 1
	packet.Counter = 0
	packet.ExpectedRToLZR = SYN_ACK
	packet.Seqnum = randomISN()
	packet.Acknum = 0
	packet.LZRResponseL = 0
	packet.Data = ""
	packet.Fingerprint = ""
	packet.SYN = false
	packet.ACK = false
	packet.PUSH = false
	packet.RST = false
	packet.FIN = false
}

// clone returns an independent copy (packet_metadata holds only values).
func (packet *packet_metadata) clone() *packet_metadata {
	cp := *packet
	return &cp
}

func (packet *packet_metadata) windowZero() bool {
	if packet.Window == 0 && packet.SYN && packet.ACK {
		return true
	}
	return false
}

func (packet *packet_metadata) hasData() bool {
	if len(packet.Data) > 0 {
		return true
	}
	return false
}

func (packet *packet_metadata) syncHandshakeNum(h int) {

	packet.HandshakeNum = h

}

func (packet *packet_metadata) getHandshakeNum() int {
	return packet.HandshakeNum

}

func (packet *packet_metadata) updateResponse(state string) {

	packet.ExpectedRToLZR = state

}

func (packet *packet_metadata) updateResponseL(data []byte) {

	packet.LZRResponseL = len(data)

}
func (packet *packet_metadata) incrementCounter() {

	packet.Counter += 1

}

func (packet *packet_metadata) updateTimestamp() {

	packet.Timestamp = time.Now()

}

func (packet *packet_metadata) startProcessing() {

	packet.Processing = true

}

func (packet *packet_metadata) finishedProcessing() {

	packet.Processing = false

}

func (packet *packet_metadata) updateData(payload string) {

	packet.Data = payload

}

func (packet *packet_metadata) validationFail() {

	packet.ValFail = true

}

func (packet *packet_metadata) getValidationFail() bool {

	return packet.ValFail

}

func (packet *packet_metadata) getSourceMac() string {

	return packet.Smac

}

func (packet *packet_metadata) fingerprintData() {

	packet.Fingerprint = fingerprintResponse(packet.Data)
	if packet.Data != "" {
		packet.DataB64 = base64.StdEncoding.EncodeToString([]byte(packet.Data))
	}
	if _, reason := Refusal(packet.Data); reason != "" {
		packet.Refused = reason
	}
	if strings.Contains(packet.Fingerprint, "tls") || strings.Contains(packet.Fingerprint, "ssl") {
		packet.TLSVersion, packet.TLSAlert = ParseTLSReply([]byte(packet.Data))
	}

}

func (packet *packet_metadata) setHyperACKtive(ackingFirewall bool) {

	packet.HyperACKtive = ackingFirewall

}
