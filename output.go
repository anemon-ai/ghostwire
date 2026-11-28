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

// Modified by Anemon (2026): see NOTICE. Changes in this file: Closed counter, ZeroWindow only for SYN-ACKs; summary updated under a lock; counted hand-off to the writer (emit); input and send errors counted instead of stopping the run; frames sent on a raw AF_PACKET socket.

package ghostwire

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	summaryLZR = &summary{}
	summaryMu  sync.Mutex

	// emitted counts records handed to the writer, written those it wrote;
	// the run ends only when both are equal.
	emitted atomic.Int64
	written atomic.Int64
)

type output_file struct {
	F *bufio.Writer
}

type summary struct {
	TotalResponses int
	ZeroWindow     int
	ACKed          int
	Data           int
	No_SYNACK      int
	Rst            int
	Fin            int
	Resp_ack       int
	HyperACKtive   int
	Closed         int // a RST answered the SYN
	InputErrors    int // input lines skipped as malformed
	SendErrors     int // packets the interface refused to send
}

func Summarize(t time.Duration) {
	fmt.Fprintln(os.Stderr, "Runtime:", t)
	summaryMu.Lock()
	out, _ := json.Marshal(summaryLZR)
	summaryMu.Unlock()
	fmt.Fprintln(os.Stderr, string(out))
	for k, v := range GetFingerprints() {
		fmt.Fprintln(os.Stderr, k+":", v)
	}
}

func addToSummary(packet *packet_metadata) {
	summaryMu.Lock()
	defer summaryMu.Unlock()
	summaryLZR.TotalResponses += 1
	if packet.HyperACKtive {
		summaryLZR.HyperACKtive += 1
		return
	}
	closed := packet.RST && packet.ExpectedRToLZR == SYN_ACK
	if closed {
		summaryLZR.Closed += 1
	}
	// a SYN-ACK with a zero window (not a closed port's RST, whose window is 0)
	if packet.SYN && packet.ACK && packet.Window == 0 {
		summaryLZR.ZeroWindow += 1
	}
	if packet.ACKed {
		summaryLZR.ACKed += 1
	}
	if packet.RST {
		summaryLZR.Rst += 1
	}
	if packet.FIN {
		summaryLZR.Fin += 1
	}
	if packet.ExpectedRToLZR == SYN_ACK && !closed {
		summaryLZR.No_SYNACK += 1
	}
	if packet.Data != "" {
		summaryLZR.Data += 1
	}
	if !packet.SYN && packet.ACK {
		summaryLZR.Resp_ack += 1
	}
}

// inputError logs a skipped input line and counts it.
func inputError(what string, line string, err error) {
	summaryMu.Lock()
	summaryLZR.InputErrors++
	n := summaryLZR.InputErrors
	summaryMu.Unlock()
	if n <= 100 {
		fmt.Fprintf(os.Stderr, "skipping %s %q: %v\n", what, line, err)
	} else if n == 101 {
		fmt.Fprintln(os.Stderr, "more input errors: counted in the summary only")
	}
}

// sendPacket writes a crafted packet. A refused send is logged and counted and
// treated like a lost packet: the retransmission and timeout logic carries on.
func sendPacket(data []byte) {
	if data == nil {
		return // not built: already counted
	}
	if err := writeFrame(data); err != nil {
		summaryMu.Lock()
		summaryLZR.SendErrors++
		n := summaryLZR.SendErrors
		summaryMu.Unlock()
		if n <= 100 {
			fmt.Fprintln(os.Stderr, "send failed:", err)
		} else if n == 101 {
			fmt.Fprintln(os.Stderr, "more send errors: counted in the summary only")
		}
	}
}

// emit hands a copy of packet to the writer, so later changes to packet never
// race with the writer and the exit can wait for every record.
func emit(writingQueue *FIFO, packet *packet_metadata) {
	emitted.Add(1)
	writingQueue.Push(packet.clone())
}

// Drained reports whether every emitted record has been written.
func Drained() bool {
	return emitted.Load() == written.Load()
}

func (f *output_file) Record(packet *packet_metadata, handshakes []string) {
	defer written.Add(1)
	packet.fingerprintData(handshakes)
	if FeedZGrab() {
		if packet.Fingerprint != "" {
			fmt.Println(packet.Saddr + ",," + packet.Fingerprint + "," + strconv.Itoa(packet.Sport))
		}
	}
	addToSummary(packet)
	out, _ := json.Marshal(packet)
	if _, err := f.F.Write(out); err != nil {
		f.F.Flush()
		log.Fatalf("writing results: %v", err)
	}
	if err := f.F.WriteByte('\n'); err != nil {
		f.F.Flush()
		log.Fatalf("writing results: %v", err)
	}
}

func InitFile(fname string) *output_file {
	var f *os.File
	if fname == "-" {
		f = os.Stdout
	} else {
		file, err := os.OpenFile(fname, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("opening results file: %v", err)
		}
		f = file
	}
	return &output_file{F: bufio.NewWriter(f)}
}
