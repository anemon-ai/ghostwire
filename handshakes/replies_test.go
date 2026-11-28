// Copyright 2026 Anemon. Licensed under the Apache License, Version 2.0.

package handshakes

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"

	"github.com/anemon-ai/ghostwire"
)

// testdata/replies.json holds replies captured from real servers on the
// bench (and a few emulated ones, marked in "server"), with the probes that
// drew them. Each reply must get the recorded name for each of those probes.
// go test ./handshakes -run TestReplies -update recomputes the names; it
// fails if a name is outside the service's "accept" list (or "unknown").

var update = flag.Bool("update", false, "recompute the names in testdata/replies.json")

type reply struct {
	Service string            `json:"service"`
	Server  string            `json:"server"`
	Accept  []string          `json:"accept"`
	Probes  []string          `json:"probes"`
	Reply   string            `json:"reply"`
	Names   map[string]string `json:"names"`
}

// own is the probe of each service and the name it must give its server.
var own = map[string][2]string{
	"amqp": {"amqp", "amqp"}, "bgp": {"bgp", "bgp"}, "dnp3": {"dnp3", "dnp3"}, "dns": {"dns", "dns"},
	"fox": {"fox", "fox"}, "ftp": {"ftp", "ftp"}, "imap": {"imap", "imap"}, "ipp": {"ipp", "ipp"},
	"kubernetes": {"kubernetes", "kubernetes"}, "memcached": {"memcached_ascii", "memcached_ascii"},
	"modbus": {"modbus", "modbus"}, "mongodb": {"mongodb", "mongodb"}, "mqtt": {"mqtt", "mqtt"},
	"mssql": {"mssql", "mssql"}, "mysql": {"mysql", "mysql"}, "oracle": {"oracle", "oracle"},
	"pop3": {"pop3", "pop3"}, "postgres": {"postgres", "postgres"}, "pptp": {"pptp", "pptp"},
	"rdp": {"rdp", "rdp"}, "redis": {"redis", "redis"}, "rtsp": {"rtsp", "rtsp"},
	"siemens": {"siemens", "siemens"}, "smb": {"smb", "smb"}, "smtp": {"smtp", "smtp"},
	"telnet": {"telnet", "telnet"}, "vnc": {"vnc", "vnc"}, "x11": {"x11", "x11"},
}

func TestReplies(t *testing.T) {
	b, err := os.ReadFile("testdata/replies.json")
	if err != nil {
		t.Fatal(err)
	}
	var rs []reply
	if err := json.Unmarshal(b, &rs); err != nil {
		t.Fatal(err)
	}
	ownSeen := map[string]bool{}
	for i := range rs {
		r := &rs[i]
		raw, err := base64.StdEncoding.DecodeString(r.Reply)
		if err != nil {
			t.Fatalf("fixture %d: %v", i, err)
		}
		if *update {
			r.Names = map[string]string{}
		}
		for _, p := range r.Probes {
			got := ghostwire.Fingerprint(string(raw), p)
			if *update {
				r.Names[p] = got
				if got != "unknown" && !slices.Contains(r.Accept, got) {
					t.Errorf("%s (%s), probe %s: named %q, not one of %v", r.Service, r.Server, p, got, r.Accept)
				}
				continue
			}
			if want := r.Names[p]; got != want {
				t.Errorf("%s (%s), probe %s: named %q, want %q", r.Service, r.Server, p, got, want)
			}
		}
		if o, ok := own[r.Service]; ok && slices.Contains(r.Probes, o[0]) {
			ownSeen[r.Service] = true
			if got := ghostwire.Fingerprint(string(raw), o[0]); got != o[1] {
				t.Errorf("%s (%s): its own probe %s names it %q, want %q", r.Service, r.Server, o[0], got, o[1])
			}
		}
	}
	for s := range own {
		if !ownSeen[s] {
			t.Errorf("%s: no fixture for its own probe", s)
		}
	}
	if *update && !t.Failed() {
		out, _ := json.MarshalIndent(rs, "", " ")
		if err := os.WriteFile("testdata/replies.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
