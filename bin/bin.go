// Modified by Anemon (2026): see NOTICE. Changes in this file: one pool of
// per-connection workers (3 x -w) instead of three pools that re-queued busy
// connections; no shared flags between goroutines; the run ends only after
// every result is written, without a busy loop. The run ends as soon as
// nothing is pending; the no-change watchdog is only a safety net.

package bin

import (
	"fmt"
	"log"
	"os"
	"runtime/pprof"
	"sync/atomic"
	"time"

	"github.com/anemon-ai/ghostwire"
)

func LZRMain() {

	start := time.Now()

	// read in config
	options, ok := ghostwire.Parse()
	if !ok {
		fmt.Fprintln(os.Stderr, "Failed to parse command line options, exiting.")
		os.Exit(2)
	}

	// CPU profiling
	if options.CPUProfile != "" {
		f, err := os.Create(options.CPUProfile)
		if err != nil {
			log.Fatal(err)
		}
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}

	// initialise
	ipMeta := ghostwire.ConstructPacketStateMap(options)
	f := ghostwire.InitFile(options.Filename)
	ghostwire.InitParams()
	fmt.Fprintln(os.Stderr, "++Queue size:", ghostwire.QueueSize())

	writingQueue := ghostwire.ConstructWritingQueue(options.Workers)
	timeoutQueue := ghostwire.ConstructTimeoutQueue(options.Workers)
	retransmitQueue := ghostwire.ConstructRetransmitQueue(options.Workers)
	ghostwire.ConstructWaitQueue()

	// -w was the number of workers per channel (input, capture, timeouts):
	// the same number of goroutines now serves all three.
	workers := ghostwire.NewWorkers(3*options.Workers, ghostwire.QueueSize())
	ghostwire.ConstructPcapRoutine(options.Workers, workers)
	ghostwire.PollTimeoutRoutine(&ipMeta, timeoutQueue, retransmitQueue, workers,
		options.Timeout, options.RetransmitSec)
	workers.Start(options, &ipMeta, timeoutQueue, retransmitQueue, writingQueue)

	// the only goroutine writing results
	go func() {
		for {
			input, ok := writingQueue.Pop()
			if !ok {
				return
			}
			f.Record(input, options.Handshakes)
		}
	}()

	inputDone := ghostwire.ConstructIncomingRoutine(workers)

	// Safety net: when the state table stays the same size with no change for
	// timeout x handshakes x 2 s while targets are still pending, give up on
	// them (upstream LZR used this watchdog as the normal end of every run).
	var stuck atomic.Bool
	go func() {
		interval := time.Duration(options.Timeout*ghostwire.NumHandshakes()*2) * time.Second
		lastSize, _ := ipMeta.CountAndHasUpdates()
		lastChange := time.Now()
		for !stuck.Load() {
			time.Sleep(200 * time.Millisecond)
			size, changed := ipMeta.CountAndHasUpdates()
			if changed || size != lastSize || size == 0 {
				lastSize, lastChange = size, time.Now()
				continue
			}
			if time.Since(lastChange) >= interval {
				stuck.Store(true)
			}
		}
	}()

	inputDone.Wait()

	// Cooldown for late answers. With -sendSYNs every target waiting for an
	// answer is in the state table, so an empty table ends the cooldown early;
	// with ZMap's output piped in, late SYN-ACKs come through ZMap, so the
	// whole cooldown is kept.
	fmt.Fprintf(os.Stderr, "In cooldown for up to %d seconds to receive SYN ACK packets on the wire\n", options.Cooldown)
	cooldownEnd := time.Now().Add(time.Duration(options.Cooldown) * time.Second)
	for time.Now().Before(cooldownEnd) {
		if !ghostwire.ReadZMap() && ipMeta.IsEmpty() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "incoming is done, now waiting for pending handshakes")

	// Every pending target ends by an answer or its own timeouts.
	for !ipMeta.IsEmpty() && !stuck.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if stuck.Load() {
		fmt.Fprintf(os.Stderr, "no progress for %d s: abandoning %d pending targets\n",
			options.Timeout*ghostwire.NumHandshakes()*2, ipMeta.Count())
	} else {
		fmt.Fprintln(os.Stderr, "handshakes are completed")
	}
	stuck.Store(true) // stops the safety net

	// wait until the writer has written every result handed to it
	for !ghostwire.Drained() {
		time.Sleep(10 * time.Millisecond)
	}
	if options.MemProfile != "" {
		mf, err := os.Create(options.MemProfile)
		if err != nil {
			log.Fatal(err)
		}
		pprof.WriteHeapProfile(mf)
		mf.Close()
	}
	if err := f.F.Flush(); err != nil {
		log.Fatalf("writing results: %v", err)
	}
	ghostwire.Summarize(time.Since(start))
}
