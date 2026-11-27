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

// Modified by Anemon (2026): see NOTICE. Changes in this file: the result is
// written after its state is removed (ACKed is final) and as a copy; after a
// silent wait the next probe goes on the same connection; the ACKing-firewall
// test runs once per host; a filter probe's state is complete before its SYN.

package ghostwire

// waitHandshake reports whether handshake n sends nothing (wait: listen for a
// server that speaks first).
func waitHandshake(opts *options, n int) bool {
	if n < 0 || n >= len(opts.Handshakes) {
		return false
	}
	h, ok := GetHandshake(opts.Handshakes[n])
	return ok && len(h.GetData("")) == 0
}

func handleExpired(opts *options, packet *packet_metadata, ipMeta *pState,
	timeoutQueue chan *packet_metadata, retransmitQueue chan *packet_metadata,
	writingQueue chan *packet_metadata) {

	handshakeNum := ipMeta.getHandshake(packet)

	// No more handshakes to try, because:
	// 1. it was a filter (HAF) packet to begin with
	// 2. all handshakes were tried
	// 3. no SYN-ACK (or a RST to the SYN: closed port)
	if packet.HyperACKtive || (handshakeNum >= (len(opts.Handshakes) - 1)) ||
		(packet.ExpectedRToLZR == SYN_ACK && !ForceAllHandshakes()) {
		closeExisting(packet)
		packet.syncHandshakeNum(handshakeNum)
		// read before removing: the state is gone afterwards
		recordedData := ipMeta.getData(packet)

		// remove from state first, so the record carries its final ACKed flag
		packet = ipMeta.remove(packet)

		// document a failure unless an earlier handshake already succeeded
		if !packet.HyperACKtive && !(ForceAllHandshakes() && recordedData && !(packet.hasData())) {
			if !(!(packet.hasData()) && RecordOnlyData()) {
				emit(writingQueue, packet)
			} else {
				addToSummary(packet)
			}
		}
		return
	}

	// try another handshake

	// record all successful fingerprints when forcing all handshakes
	if ForceAllHandshakes() && packet.hasData() {
		packet.syncHandshakeNum(handshakeNum)
		emit(writingQueue, packet)
	}

	if waitHandshake(opts, handshakeNum) && !packet.RST && !packet.FIN &&
		(packet.ExpectedRToLZR == ACK || packet.ExpectedRToLZR == DATA) {
		// The server stayed silent on an open connection and nothing was
		// sent on it: send the next probe on the same connection instead of
		// a RST and a new SYN.
		ipMeta.incHandshake(packet)
		packet.Counter = 0
		SendAck(opts, packet, ipMeta, timeoutQueue, retransmitQueue, writingQueue, true, true, ACK)
	} else {
		closeExisting(packet)
		packet.updatePacketFlow()
		ipMeta.incHandshake(packet)
		SendSyn(packet, ipMeta, timeoutQueue)
	}

	// also filter for ACKing firewalls (HyperACKtive hosts), once per host
	if handshakeNum == 0 && HyperACKtiveFiltering() && hafStart(packet.Saddr) {
		for i := 0; i < getNumFilters(); i++ {
			highPortPacket := createFilterPacket(packet)
			// the probe's state is complete before its SYN leaves, so its
			// SYN-ACK, handled by another worker, always finds it
			ipMeta.registerFilter(highPortPacket, 1, packet.Sport)
			SendSyn(highPortPacket, ipMeta, timeoutQueue)
		}
	}
}

// closeExisting resets the connection unless it is already closed or was
// never opened.
func closeExisting(packet *packet_metadata) {
	if !(packet.RST && !packet.ACK) && !(packet.ExpectedRToLZR == SYN_ACK) && !packet.RST {
		sendPacket(constructRST(packet))
	}
}
