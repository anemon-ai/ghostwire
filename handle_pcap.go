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

// Modified by Anemon (2026): see NOTICE. Changes in this file: the target hostname follows the connection; probe sent when a zero window opens; a closed port's RST ends the target; ACKing-firewall answers counted per host; no exit on a refused send; results reach the writer as copies.

package ghostwire

func closeConnection(packet *packet_metadata, ipMeta *pState, writingQueue chan *packet_metadata, write bool, ackingFirewall bool) {

	sendPacket(constructRST(packet))
	// remove from state, we are done now
	packet = ipMeta.remove(packet)
	if write {
		packet.setHyperACKtive(ackingFirewall)

		if !(!(packet.hasData()) && RecordOnlyData()) {
			emit(writingQueue, packet)
		} else {
			addToSummary(packet)
		}
	}
}

func HandlePcap(opts *options, packet *packet_metadata, ipMeta *pState, timeoutQueue chan *packet_metadata,
	retransmitQueue chan *packet_metadata, writingQueue chan *packet_metadata) {

	verified := ipMeta.verifyScanningIP(packet)
	if !verified {
		packet.incrementCounter()
		packet.updateTimestamp()
		packet.validationFail()
		timeoutQueue <- packet.clone()
		return
	}

	isHyperACKtive := ipMeta.getHyperACKtiveStatus(packet)
	handshakeNum := ipMeta.getHandshake(packet)
	stored, _ := ipMeta.find(packet)
	if stored != nil && packet.Hostname == "" {
		// a captured packet does not know the target's hostname (SNI)
		packet.Hostname = stored.Hostname
	}

	// for every ack received, mark as accepting data (not a RST to our SYN)
	if (!packet.SYN) && packet.ACK && !(packet.RST && stored != nil && stored.ExpectedRToLZR == SYN_ACK) {
		ipMeta.updateAck(packet)
	}
	// exit condition
	if len(packet.Data) > 0 {
		packet.updateResponse(DATA)
		ipMeta.updateData(packet)

		// if not stopping here, send off to handleExpired
		if ForceAllHandshakes() {
			handleExpired(opts, packet, ipMeta, timeoutQueue, retransmitQueue, writingQueue)
			return
		}

		packet.syncHandshakeNum(handshakeNum)

		closeConnection(packet, ipMeta, writingQueue, true, isHyperACKtive)
		return
	}
	// closed connection
	if packet.RST || packet.FIN {
		if stored != nil && stored.ExpectedRToLZR == SYN_ACK {
			// RST to our SYN: the port is closed, no handshake to try
			packet.ExpectedRToLZR = SYN_ACK
		}
		packet.HyperACKtive = isHyperACKtive
		handleExpired(opts, packet, ipMeta, timeoutQueue, retransmitQueue, writingQueue)
		return
	}

	// maximum filter SYN-ACKs reached? (filterACKs + original ACK + this ack)
	if handshakeNum == 1 && HyperACKtiveFiltering() && !isHyperACKtive {
		if hafResponses(packet.Saddr) > getNumFiltersThreshold() {
			closeConnection(packet, ipMeta, writingQueue, true, true)
			return
		}
	}

	// the zero window opened: send the probe now
	if stored != nil && stored.ExpectedRToLZR == WINDOW && !packet.SYN && packet.ACK && packet.Window > 0 {
		zwSet(packet.Saddr, zwOpens)
		stored.Window = packet.Window
		stored.Counter = 0
		if waitHandshake(opts, handshakeNum) {
			// wait has nothing to send: the connection is already
			// acknowledged, so just start listening
			stored.updateResponse(ACK)
			stored.updateTimestamp()
			ipMeta.update(stored)
			waitQueue <- stored.clone()
			return
		}
		SendAck(opts, stored, ipMeta, timeoutQueue, retransmitQueue, writingQueue, true, true, ACK)
		return
	}

	// a bare ACK while the wait probe listens changes nothing: keep the
	// -wait clock running
	if !packet.SYN && packet.ACK && stored != nil && stored.ExpectedRToLZR == ACK &&
		waitHandshake(opts, handshakeNum) {
		return
	}

	// for every ack received, mark as accepting data
	if (!packet.SYN) && packet.ACK {
		packet.updateResponse(DATA)
		packet.updateTimestamp()
		ipMeta.update(packet)
		timeoutQueue <- packet.clone()
		return
	}

	// for every SYN-ACK send the appropriate ACK
	if packet.SYN && packet.ACK {

		if handshakeNum == 1 && HyperACKtiveFiltering() {
			// just close and record
			if isHyperACKtive {
				hafResponse(packet.Saddr)
				closeConnection(packet, ipMeta, writingQueue, false, isHyperACKtive)
				return
			}
		}
		toACK := true
		toPUSH := false
		SendAck(opts, packet, ipMeta, timeoutQueue, retransmitQueue, writingQueue,
			toACK, toPUSH, ACK)
		return
	}
}
