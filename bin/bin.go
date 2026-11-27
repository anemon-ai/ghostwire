// Modified by Anemon (2026): see NOTICE. Changes in this file: one pool of
// per-connection workers (3 x -w) instead of three pools that re-queued busy
// connections; no shared flags between goroutines; the run ends only after
// every result is written, without a busy loop.

package bin

import (
	"fmt"
	"log"
	"os"
	"runtime/pprof"
	"sync"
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

	// -w was the number of workers per channel (input, capture, timeouts):
	// the same number of goroutines now serves all three.
	workers := ghostwire.NewWorkers(3*options.Workers, ghostwire.QueueSize())
	ghostwire.ConstructPcapRoutine(options.Workers, workers)
	ghostwire.PollTimeoutRoutine(&ipMeta, timeoutQueue, retransmitQueue, workers,
		options.Timeout, options.RetransmitSec)
	workers.Start(options, &ipMeta, timeoutQueue, retransmitQueue, writingQueue)

	// the only goroutine writing results
	go func() {
		for input := range writingQueue {
			f.Record(input, options.Handshakes)
		}
	}()

	inputDone := ghostwire.ConstructIncomingRoutine(workers)

	// End-of-run watchdog (unchanged logic): the run is considered finished
	// when the state table has not changed for timeout x handshakes x 2 s.
	var handshakesComplete sync.WaitGroup
	handshakesComplete.Add(1)
	go func() {
		defer handshakesComplete.Done()
		lastIpMetaSize := ipMeta.Count()
		intervalLoop := options.Timeout * ghostwire.NumHandshakes() * 2
		for {
			startTime := time.Now()
			for time.Since(startTime) < time.Duration(intervalLoop)*time.Second {
				if ipMeta.HasUpdates() {
					startTime = time.Now()
					ipMeta.ResetUpdates()
					continue
				}
				time.Sleep(time.Duration(intervalLoop) * time.Millisecond)
			}
			ipMetaSize, isIpMetaChanged := ipMeta.CountAndHasUpdates()
			if lastIpMetaSize == ipMetaSize && !isIpMetaChanged {
				fmt.Fprintln(os.Stderr, "Infinite Loop, Breaking.")
				return
			} else if ipMetaSize == 0 && isIpMetaChanged {
				fmt.Fprintln(os.Stderr, "Everything has been processed, Breaking.")
			} else {
				lastIpMetaSize = ipMeta.Count()
			}
		}
	}()

	inputDone.Wait()
	fmt.Fprintf(os.Stderr, "In cooldown for %d seconds to receive SYN ACK packets on the wire\n", options.Cooldown)
	time.Sleep(time.Duration(options.Cooldown) * time.Second)
	fmt.Fprintln(os.Stderr, "incoming is done, now waiting for handshakes timeout to be expired")
	handshakesComplete.Wait()
	fmt.Fprintln(os.Stderr, "handshakes are completed")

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
