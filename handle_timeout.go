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

// Modified by Anemon (2026): see NOTICE. Changes in this file: zero-window wait; no empty retransmission during wait.

package ghostwire

func HandleTimeout(opts *options, packet *packet_metadata, ipMeta *pState,
	timeoutQueue chan *packet_metadata, retransmitQueue chan *packet_metadata,
	writingQueue chan *packet_metadata) {

	// already dealt with
	if !ipMeta.metaContains(packet) {
		return
	}

	// zero window still closed: acknowledge once more, then give up
	if packet.ExpectedRToLZR == WINDOW {
		if packet.Counter < opts.RetransmitNum {
			packet.incrementCounter()
			packet.updateTimestamp()
			ipMeta.update(packet)
			sendBareAck(packet)
			retransmitQueue <- packet.clone()
			return
		}
		zwSet(packet.Saddr, zwNeverOpens)
		endZeroWindow(packet, ipMeta, writingQueue, true)
		return
	}

	// send again with just data (not part of the handshake)
	if (packet.Counter < opts.RetransmitNum) && !packet.HyperACKtive {
		packet.incrementCounter()

		if (packet.ExpectedRToLZR == ACK || packet.ExpectedRToLZR == DATA) &&
			waitHandshake(opts, ipMeta.getHandshake(packet)) {
			// wait sends nothing, so there is nothing to retransmit: keep
			// the clock running (retransmission plus timeout, as before)
			packet.updateTimestamp()
			ipMeta.update(packet)
			timeoutQueue <- packet.clone()
			return
		}
		if packet.ExpectedRToLZR == ACK || packet.ExpectedRToLZR == DATA {
			// pass in timeoutQ as retransmitQ to start the timeout clock
			SendAck(opts, packet, ipMeta, timeoutQueue, timeoutQueue, writingQueue,
				true, !(packet.Counter == 0), packet.ExpectedRToLZR)
		}
		if packet.ExpectedRToLZR == SYN_ACK {
			SendSyn(packet, ipMeta, timeoutQueue)
		}
		return
	}

	// this handshake timed out
	handleExpired(opts, packet, ipMeta, timeoutQueue, retransmitQueue, writingQueue)
}
