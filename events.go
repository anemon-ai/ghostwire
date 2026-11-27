/*
Copyright 2026 Anemon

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
	"sync"
)

type eventKind uint8

const (
	evInput eventKind = iota
	evPcap
	evTimeout
)

type event struct {
	kind eventKind
	p    *packet_metadata
}

// Workers handles every event of a connection (input, captured packet,
// timeout) on one goroutine chosen by a hash of the connection key, so the
// events of a connection are handled one at a time and in order, without
// locks held across a whole handler and without putting packets back into a
// queue when another worker is busy with the same connection.
type Workers struct {
	chans  []chan event
	inputs sync.WaitGroup
}

// NewWorkers creates n workers whose queues share queueSize slots (at least
// 65,536 each).
func NewWorkers(n int, queueSize int) *Workers {
	if n < 1 {
		n = 1
	}
	per := queueSize / n
	if per < 1<<16 {
		per = 1 << 16
	}
	w := &Workers{chans: make([]chan event, n)}
	for i := range w.chans {
		w.chans[i] = make(chan event, per)
	}
	return w
}

func (w *Workers) of(p *packet_metadata) chan event {
	return w.chans[fnv32(constructKey(p))%uint32(len(w.chans))]
}

func (w *Workers) DispatchInput(p *packet_metadata) {
	w.inputs.Add(1)
	w.of(p) <- event{evInput, p}
}

func (w *Workers) DispatchPcap(p *packet_metadata)    { w.of(p) <- event{evPcap, p} }
func (w *Workers) DispatchTimeout(p *packet_metadata) { w.of(p) <- event{evTimeout, p} }

// WaitInputs waits until every dispatched input has been handled.
func (w *Workers) WaitInputs() { w.inputs.Wait() }

// Start runs the workers.
func (w *Workers) Start(opts *options, ipMeta *pState, timeoutQueue chan *packet_metadata,
	retransmitQueue chan *packet_metadata, writingQueue chan *packet_metadata) {

	for _, ch := range w.chans {
		go func(ch chan event) {
			for ev := range ch {
				switch ev.kind {
				case evInput:
					if !ipMeta.MetaContains(ev.p) {
						if ReadZMap() {
							SendAck(opts, ev.p, ipMeta, timeoutQueue, retransmitQueue, writingQueue, true, false, ACK)
						} else {
							SendSyn(ev.p, ipMeta, timeoutQueue)
						}
					}
					w.inputs.Done()
				case evPcap:
					if ipMeta.MetaContains(ev.p) {
						HandlePcap(opts, ev.p, ipMeta, timeoutQueue, retransmitQueue, writingQueue)
					}
				case evTimeout:
					if ipMeta.MetaContains(ev.p) {
						HandleTimeout(opts, ev.p, ipMeta, timeoutQueue, retransmitQueue, writingQueue)
					}
				}
			}
		}(ch)
	}
}
