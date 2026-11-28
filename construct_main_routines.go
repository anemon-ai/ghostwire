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

// Modified by Anemon (2026): see NOTICE. Changes in this file: wait queue on the -wait clock; input paced in 10 ms steps; whole packets captured; queue sizes from -rate or -queue; input, capture and timeouts feed the per-connection workers (events.go); capture errors handled; gateway MAC set once.

package ghostwire

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
)

var (
	handle       *pcap.Handle
	snapshot_len int32 = 65535 // whole packets: the first reply segment is kept in full
	promiscuous  bool  = false
	source_mac   string

	destMacMu sync.RWMutex
	dest_mac  string
)

// QueueSize is the capacity of each queue: -queue when set, otherwise 256
// slots per target per second of -rate, between 1,048,576 and 16,777,216.
// A full queue makes its producer wait (backpressure); nothing is dropped.
func QueueSize() int {
	if *queueSize > 0 {
		return *queueSize
	}
	n := 256 * *rate
	if n < 1<<20 {
		n = 1 << 20
	}
	if n > 1<<24 {
		n = 1 << 24
	}
	return n
}

func InitParams() {
	source_mac = getSourceMacAddr()
	setDestMac(getHostMacAddr())
}

func getDestMac() string {
	destMacMu.RLock()
	defer destMacMu.RUnlock()
	return dest_mac
}

func setDestMac(mac string) {
	destMacMu.Lock()
	dest_mac = mac
	destMacMu.Unlock()
}

// learnDestMac takes the gateway MAC from the first captured packet when no
// -gatewayMac was given.
func learnDestMac(packet *packet_metadata) {
	destMacMu.Lock()
	if dest_mac == "" {
		dest_mac = packet.getSourceMac()
	}
	destMacMu.Unlock()
}

func ConstructWritingQueue(workers int) chan *packet_metadata {
	return make(chan *packet_metadata, QueueSize())
}

// ConstructIncomingRoutine reads the targets from stdin, paced by -rate when
// LZR sends the SYNs itself, and hands each to its connection's worker. It
// returns a WaitGroup that is done once every input has been handled.
func ConstructIncomingRoutine(workers *Workers) *sync.WaitGroup {
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		scanner := bufio.NewScanner(os.Stdin)
		var destIP, destPort string

		// -rate targets a second, spread in steps of 1 or 10 ms (no bursts
		// at the start of each second); ZMap and dry-run input are not paced
		// here.
		var pace *pacer
		if !ReadZMap() && !DryRun() {
			pace = newPacer(*rate, paceStep(*rate))
			defer pace.stop()
		}

		for scanner.Scan() {
			input := scanner.Text()
			if strings.TrimSpace(input) == "" {
				continue
			}
			var packet *packet_metadata

			if ReadZMap() {
				packet = convertFromZMapToPacket(input)
			} else if DryRun() {
				// ZMap dry-run output
				if strings.Contains(input, "daddr:") {
					parts := strings.Fields(input)
					for i, part := range parts {
						if part == "daddr:" && i+1 < len(parts) {
							destIP = parts[i+1]
							break
						}
					}
				} else if strings.Contains(input, "dest:") {
					parts := strings.Fields(input)
					for i, part := range parts {
						if part == "dest:" && i+1 < len(parts) {
							destPort = strings.TrimSuffix(parts[i+1], "|")
							break
						}
					}

					if destIP != "" && destPort != "" {
						packet = convertFromInputListToPacket(destIP + ";" + destPort)
						destIP, destPort = "", ""
					}
				}
			} else {
				packet = convertFromInputListToPacket(input)
			}

			if packet == nil {
				continue
			}
			if pace != nil {
				pace.wait()
				packet.updateTimestamp()
			}
			workers.DispatchInput(packet)
		}

		if err := scanner.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "Error reading input: %v\n", err)
		}
		fmt.Fprintln(os.Stderr, "Finished Reading Input")
		workers.WaitInputs()
	}()
	return &done
}

// ConstructPcapRoutine opens the capture and hands every captured TCP packet
// to its connection's worker.
func ConstructPcapRoutine(decoders int, workers *Workers) {

	pcapdQueue := make(chan gopacket.Packet, QueueSize())
	var err error
	handle, err = pcap.OpenLive(getDevice(), snapshot_len, promiscuous, pcap.BlockForever)
	if err != nil {
		log.Fatalf("opening capture on %s: %v", getDevice(), err)
	}
	// filter out ZMap's SYNs (pure SYN)
	filter := "tcp[tcpflags] != tcp-syn"
	if IPv6Enabled() {
		filter = "(ip6 proto 6 && (ip6[53] & 4 != 0 || ip6[53] != 2))"
	}
	if err := handle.SetBPFFilter(filter); err != nil {
		log.Fatalf("setting capture filter: %v", err)
	}

	for i := 0; i < decoders; i++ {
		go func() {
			for data := range pcapdQueue {
				packet := convertToPacketM(data)
				if packet == nil {
					continue
				}
				learnDestMac(packet)
				workers.DispatchPcap(packet)
			}
		}()
	}
	go func() {
		defer handle.Close()
		defer close(pcapdQueue)
		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
		for {
			pcapPacket, err := packetSource.NextPacket()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return
				}
				continue
			}
			pcapdQueue <- pcapPacket
		}
	}()
}

// PollTimeoutRoutine starts the two timeout clocks: the timeout queue (-t) and
// the retransmission queue (-rt). Due entries go back to their workers.
func PollTimeoutRoutine(ipMeta *pState, timeoutQueue chan *packet_metadata, retransmitQueue chan *packet_metadata,
	workers *Workers, timeoutT int, timeoutR int) {

	timeoutAlg(ipMeta, timeoutQueue, workers, time.Duration(timeoutT)*time.Second)
	timeoutAlg(ipMeta, retransmitQueue, workers, time.Duration(timeoutR)*time.Second)
	if waitQueue != nil {
		timeoutAlg(ipMeta, waitQueue, workers, WaitDuration())
	}
}

// timeoutAlg peeks at the front of the queue and sleeps until it is due.
func timeoutAlg(ipMeta *pState, queue chan *packet_metadata, workers *Workers, timeout time.Duration) {

	go func() {
		for packet := range queue {
			tdif := time.Since(packet.Timestamp)
			// front of the queue is early: sleep until it is due
			if tdif < timeout {
				time.Sleep(timeout - tdif)
			}

			p, ok := ipMeta.find(packet)
			// no longer in the map
			if !ok {
				continue
			}
			// state changed since this entry was queued
			if p.ExpectedRToLZR != packet.ExpectedRToLZR {
				continue
			}
			workers.DispatchTimeout(packet)
		}
	}()
}

func ConstructRetransmitQueue(workers int) chan *packet_metadata {
	return make(chan *packet_metadata, QueueSize())
}

// waitQueue holds connections on which the wait probe listens; its clock is
// -wait, independent of the probe timeouts.
var waitQueue chan *packet_metadata

func ConstructWaitQueue() chan *packet_metadata {
	waitQueue = make(chan *packet_metadata, QueueSize())
	return waitQueue
}

func ConstructTimeoutQueue(workers int) chan *packet_metadata {
	return make(chan *packet_metadata, QueueSize())
}

// paceStep is the pacing step: 1 ms from 1,000 targets a second, so a late
// step releases a few targets rather than dozens; 10 ms below.
func paceStep(rate int) time.Duration {
	if rate >= 1000 {
		return time.Millisecond
	}
	return 10 * time.Millisecond
}

// pacer releases rate events a second evenly: a token bucket filled by the
// elapsed time (so late ticks lose nothing), holding at most two steps' worth
// (so a late tick never releases more than two steps at once).
type pacer struct {
	ticker *time.Ticker
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newPacer(rate int, step time.Duration) *pacer {
	return &pacer{
		ticker: time.NewTicker(step),
		rate:   float64(rate),
		burst:  max(2*float64(rate)*step.Seconds(), 1),
		last:   time.Now(),
	}
}

// wait blocks until one more event may go.
func (p *pacer) wait() {
	for {
		now := time.Now()
		p.tokens = min(p.tokens+p.rate*now.Sub(p.last).Seconds(), p.burst)
		p.last = now
		if p.tokens >= 1 {
			p.tokens--
			return
		}
		<-p.ticker.C
	}
}

func (p *pacer) stop() { p.ticker.Stop() }
