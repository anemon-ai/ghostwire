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

// Modified by Anemon (2026): see NOTICE. Changes in this file: sequence checks modulo 2^32; a closed port's RST to the SYN is accepted; data that acknowledges only part of the probe is accepted; state accessors hold the shard lock for every read and change; the stored packet is a copy, never shared with a queue or the output.

package ghostwire

import (
	"fmt"
	"strconv"
)

// packet_state is the per-connection state, keyed by remote IP and port.
type packet_state struct {
	HandshakeNum     int
	Ack              bool
	Data             bool
	HyperACKtive     bool
	EphemeralFilters []packet_metadata
	EphemeralRespNum int
	ParentSport      int // used for filter packets
	Packet           *packet_metadata
}

func ConstructPacketStateMap(opts *options) pState {
	return NewpState()
}

func constructKey(packet *packet_metadata) string {
	return packet.Saddr + ":" + strconv.Itoa(packet.Sport)
}

func constructParentKey(packet *packet_metadata, parentSport int) string {
	return packet.Saddr + ":" + strconv.Itoa(parentSport)
}

func (ipMeta *pState) metaContains(p *packet_metadata) bool {
	return ipMeta.Has(constructKey(p))
}

func (ipMeta *pState) MetaContains(p *packet_metadata) bool {
	return ipMeta.metaContains(p)
}

// find returns a copy of the stored packet.
func (ipMeta *pState) find(p *packet_metadata) (*packet_metadata, bool) {
	var out *packet_metadata
	ok := ipMeta.view(constructKey(p), func(ps *packet_state) {
		out = ps.Packet.clone()
	})
	return out, ok
}

// update stores a copy of p as the connection's current packet.
func (ipMeta *pState) update(p *packet_metadata) {
	cp := p.clone()
	ipMeta.upsert(constructKey(p),
		func() *packet_state { return &packet_state{} },
		func(ps *packet_state) {
			if cp.Hostname == "" && ps.Packet != nil {
				cp.Hostname = ps.Packet.Hostname // keep the target's hostname
			}
			ps.Packet = cp
		})
}

func (ipMeta *pState) incHandshake(p *packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.HandshakeNum++ })
}

func (ipMeta *pState) updateAck(p *packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.Ack = true })
}

func (ipMeta *pState) getAck(p *packet_metadata) bool {
	v := false
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.Ack })
	return v
}

func (ipMeta *pState) incEphemeralResp(p *packet_metadata, sport int) bool {
	return ipMeta.with(constructParentKey(p, sport), func(ps *packet_state) { ps.EphemeralRespNum++ })
}

func (ipMeta *pState) getEphemeralRespNum(p *packet_metadata) int {
	v := 0
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.EphemeralRespNum })
	return v
}

func (ipMeta *pState) getHyperACKtiveStatus(p *packet_metadata) bool {
	v := false
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.HyperACKtive })
	return v
}

func (ipMeta *pState) setHyperACKtiveStatus(p *packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.HyperACKtive = true })
}

func (ipMeta *pState) setParentSport(p *packet_metadata, sport int) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.ParentSport = sport })
}

func (ipMeta *pState) getParentSport(p *packet_metadata) int {
	v := 0
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.ParentSport })
	return v
}

// registerFilter creates the state of an ACKing-firewall filter probe before
// its SYN is sent, so its SYN-ACK always finds it complete.
func (ipMeta *pState) registerFilter(p *packet_metadata, handshakeNum int, parentSport int) {
	cp := p.clone()
	ipMeta.upsert(constructKey(p),
		func() *packet_state { return &packet_state{} },
		func(ps *packet_state) {
			ps.Packet = cp
			ps.HandshakeNum = handshakeNum
			ps.HyperACKtive = true
			ps.ParentSport = parentSport
		})
}

func (ipMeta *pState) recordEphemeral(p *packet_metadata, ephemerals []packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) {
		ps.EphemeralFilters = append(ps.EphemeralFilters, ephemerals...)
	})
}

func (ipMeta *pState) getEphemeralFilters(p *packet_metadata) ([]packet_metadata, bool) {
	var out []packet_metadata
	ok := ipMeta.view(constructKey(p), func(ps *packet_state) {
		out = append([]packet_metadata(nil), ps.EphemeralFilters...)
	})
	return out, ok
}

func (ipMeta *pState) updateData(p *packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.Data = true })
}

func (ipMeta *pState) getData(p *packet_metadata) bool {
	v := false
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.Data })
	return v
}

func (ipMeta *pState) getHandshake(p *packet_metadata) int {
	v := 0
	ipMeta.view(constructKey(p), func(ps *packet_state) { v = ps.HandshakeNum })
	return v
}

func (ipMeta *pState) incrementCounter(p *packet_metadata) bool {
	return ipMeta.with(constructKey(p), func(ps *packet_state) { ps.Packet.incrementCounter() })
}

// remove deletes the connection's state and copies its ACK flag into packet.
func (ipMeta *pState) remove(packet *packet_metadata) *packet_metadata {
	if ps := ipMeta.take(constructKey(packet)); ps != nil {
		packet.ACKed = ps.Ack
	} else {
		packet.ACKed = false
	}
	return packet
}

// verifySA checks a received packet against the stored state, in sequence
// space arithmetic (modulo 2^32: sequence numbers are random 32-bit values).
func verifySA(pMap *packet_metadata, pRecv *packet_metadata) bool {
	seq := func(v int) uint32 { return uint32(v) }
	if pRecv.SYN && pRecv.ACK {
		return seq(pRecv.Acknum) == seq(pMap.Seqnum+1)
	}
	// a closed port's RST|ACK to our SYN (sequence 0, acknowledging the SYN)
	if pRecv.RST && pMap.ExpectedRToLZR == SYN_ACK {
		return seq(pRecv.Acknum) == seq(pMap.Seqnum+1)
	}
	if seq(pRecv.Seqnum) == seq(pMap.Seqnum) || seq(pRecv.Seqnum) == seq(pMap.Seqnum+1) {
		if seq(pRecv.Acknum) == seq(pMap.Acknum+pMap.LZRResponseL) {
			return true
		}
		if pRecv.Acknum == 0 { // for RSTs
			return true
		}
		// data the server sent before reading all of the probe (a
		// server-first protocol): it acknowledges none or part of it
		if len(pRecv.Data) > 0 && seq(pRecv.Acknum)-seq(pMap.Acknum) < seq(pMap.LZRResponseL) {
			return true
		}
	}
	return false
}

func (ipMeta *pState) verifyScanningIP(pRecv *packet_metadata) bool {
	pMap, ok := ipMeta.find(pRecv)
	if !ok {
		return false
	}
	if (pMap.Saddr == pRecv.Saddr) && (pMap.Dport == pRecv.Dport) && (pMap.Sport == pRecv.Sport) {
		if verifySA(pMap, pRecv) {
			return true
		}
	}
	if DebugOn() {
		fmt.Println(pMap.Saddr, "====")
		fmt.Println("recv seq num:", pRecv.Seqnum)
		fmt.Println("stored seqnum: ", pMap.Seqnum)
		fmt.Println("recv ack num:", pRecv.Acknum)
		fmt.Println("stored acknum: ", pMap.Acknum)
		fmt.Println("received response length: ", len(pRecv.Data))
		fmt.Println("stored response length: ", pMap.LZRResponseL)
		fmt.Println(pMap.Saddr, "====")
	}
	return false
}
