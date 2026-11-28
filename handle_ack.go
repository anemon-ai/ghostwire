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

// Modified by Anemon (2026): see NOTICE. Changes in this file: the wait probe listens on the -wait clock; a zero-window SYN-ACK is acknowledged and the window awaited; no exit on a refused send; queues and the writer get copies.

package ghostwire

func SendAck(opts *options, synack *packet_metadata, ipMeta *pState,
	timeoutQueue chan *packet_metadata, retransmitQueue chan *packet_metadata,
	writingQueue chan *packet_metadata, toACK bool, toPUSH bool, expectedResponse string) {

	if synack.windowZero() {
		if zwVerdict(synack.Saddr) == zwNeverOpens {
			// this host's zero window never opened: not a real SYN-ACK
			endZeroWindow(synack, ipMeta, writingQueue, false)
			return
		}
		// acknowledge it and wait (retransmission clock) for the window to
		// open, as a SYN-cookie front end does once the server is connected
		synack.updateResponse(WINDOW)
		synack.updateResponseL(nil)
		synack.Counter = 0
		synack.updateTimestamp()
		ipMeta.update(synack)
		sendBareAck(synack)
		retransmitQueue <- synack.clone()
		return
	}

	// which handshake
	handshakeNum := ipMeta.getHandshake(synack)
	// All handshakes already tried (a retransmission or a follow-up packet from
	// the host): ignore the packet.
	if handshakeNum >= len(opts.Handshakes) {
		return
	}
	handshake, _ := GetHandshake(opts.Handshakes[handshakeNum])

	// send ACK with data
	ack, payload := constructData(handshake, synack, toACK, toPUSH)

	synack.updateResponse(expectedResponse)
	synack.updateResponseL(payload)
	synack.updateTimestamp()
	ipMeta.update(synack)
	sendPacket(ack)

	synack.updateTimestamp()
	if waitQueue != nil && expectedResponse == ACK && waitHandshake(opts, handshakeNum) {
		// the wait probe sends nothing: listen for -wait seconds
		waitQueue <- synack.clone()
		return
	}
	retransmitQueue <- synack.clone()
}

// endZeroWindow records a zero-window SYN-ACK that never opened, as LZR did,
// and ends the target (LZR left its state behind, which retransmitted the SYN
// and wrote the target up to three times).
func endZeroWindow(synack *packet_metadata, ipMeta *pState, writingQueue chan *packet_metadata, acked bool) {
	if acked {
		sendPacket(constructRST(synack))
	}
	synack = ipMeta.remove(synack)
	if !(RecordOnlyData()) {
		emit(writingQueue, synack)
	} else {
		addToSummary(synack)
	}
}
