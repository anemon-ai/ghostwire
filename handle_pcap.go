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

// Modified by Anemon (2026): see NOTICE. Changes in this file: no exit on a refused send; results reach the writer as copies.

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

	// for every ack received, mark as accepting data
	if (!packet.SYN) && packet.ACK {
		ipMeta.updateAck(packet)
	}
	// exit condition
	if len(packet.Data) > 0 {
		packet.updateResponse(DATA)
		ipMeta.updateData(packet)

		// if not stopping here, send off to handleExpired
		if ForceAllHandshakes() {
			handleExpired(opts, packet, ipMeta, timeoutQueue, writingQueue)
			return
		}

		packet.syncHandshakeNum(handshakeNum)

		closeConnection(packet, ipMeta, writingQueue, true, isHyperACKtive)
		return
	}
	// closed connection
	if packet.RST || packet.FIN {
		handleExpired(opts, packet, ipMeta, timeoutQueue, writingQueue)
		return
	}

	// maximum filter SYN-ACKs reached? (filterACKs + original ACK + this ack)
	if handshakeNum == 1 && HyperACKtiveFiltering() && !isHyperACKtive {
		if ipMeta.getEphemeralRespNum(packet) > getNumFiltersThreshold() {
			closeConnection(packet, ipMeta, writingQueue, true, true)
			return
		}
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
				parentSport := ipMeta.getParentSport(packet)
				ipMeta.incEphemeralResp(packet, parentSport)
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
