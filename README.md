Ghostwire
=========

Fast service identification on any port, with modern TLS 1.2/1.3 fingerprinting.

Ghostwire is a fork of [LZR](https://github.com/stanford-esrg/lzr) by the Stanford Empirical Security Research Group, maintained by [Anemon](https://github.com/anemon-ai). LZR works with [ZMap](https://github.com/zmap/zmap) to detect and fingerprint unexpected services on unexpected ports with very few extra packets. The design is described in the original [paper](https://lizizhikevich.github.io/assets/papers/lzr.pdf) (USENIX Security '21).

### Changes from LZR

- Go 1.27, maintained gopacket fork, no MongoDB driver dependency
- Race-free state and per-connection workers; malformed input and send errors no longer stop a run; queues that grow and shrink with the work pending
- Pure Go packet I/O on Linux AF_PACKET (no libpcap, no cgo): one static binary that needs CAP_NET_RAW only; interface, source IP and gateway MAC detected when not given
- SSH identified when binary data follows the banner, and from OpenSSH refusals; replies kept whole, with the exact bytes in `data_b64`
- The run ends when nothing is pending (no fixed 30 s tail); targets paced evenly
- On the wire (see "Probing" below): one connection per target where LZR used two, services behind SYN-cookie front ends identified, closed ports ended by their RST, the ACKing-firewall test once per host, client-like SYNs
- TLS probe with a current ClientHello (TLS 1.3 and 1.2, X25519, ALPN, SNI from the target or `-sni`); LZR's hello kept as `tls-legacy`; `tls_version` and `tls_alert` in the output
- Every probe tested against a real server (see "Probes and naming" below): SMB, RTSP and IPP probes corrected, X11, Oracle and non-Windows RDP now named, wrong names removed (RDP as S7, Redis as SSH, SMTP or POP3), always one name per reply

Output remains compatible with LZR's JSON format; added fields are listed under "Output".

## Building

With Docker (a static binary in an empty image, run as an unprivileged user with CAP_NET_RAW only):
```
$ docker build -t ghostwire .
$ docker run --rm -i --network host --cap-drop ALL --cap-add NET_RAW ghostwire -sendSYNs ... < targets
```

Native (Go only; Linux):
```
$ make            # static binary, no cgo
$ make caps       # optional: setcap cap_net_raw+ep, to run it without root
```

Ghostwire handles TCP sessions the kernel did not open, so the kernel must not send RSTs for the source IP used by ZMap and Ghostwire. The rule is kept separate from the build:
```
$ make rst-drop source-ip=192.0.2.10          # IPv4 -> iptables
$ make rst-drop source-ip=2001:db8::10        # IPv6 -> ip6tables
$ make rst-drop-remove source-ip=192.0.2.10   # remove it after the scan
```
If also performing full L7 handshakes, set up [ZGrab2](https://github.com/zmap/zgrab2).

## Usage

To fingerprint unexpected services on an random port (9002):

```
sudo zmap --target-port=9002 --output-filter="success = 1 && repeat = 0" \
-f "saddr,daddr,sport,dport,seqnum,acknum,window" -O json --source-ip=$source-ip | \
sudo ./ghostwire --handshakes http,tls
```

To complete full L7 handshakes of unexpected services on an random port (9002), substitute ``port=x`` in ``etc/all.ini`` with ``port=9002`` and run the following command:

```
sudo zmap --target-port=9002 --output-filter="success = 1 && repeat = 0" \
-f "saddr,daddr,sport,dport,seqnum,acknum,window" -O json --source-ip=$source-ip | \
sudo ./ghostwire --handshakes wait,http,tls -feedZGrab | \
zgrab multiple -c etc/all.ini 
```

To scan a custom list of IP:Port (i.e., using Ghostwire rather than ZMap to open connections):

```
sudo ./ghostwire --handshakes http -sendSYNs -rate $PACKETS_PER_SECOND <services_list
```

The sending interface is the default route's, the source IP that interface's address, and the gateway MAC the default gateway's from the kernel neighbour table (resolved by the kernel when not there yet). `-sendInterface`, `-sourceIP` and `-gatewayMac` override them, and are printed at start with `(detected)` when not given. With ZMap piped in only the interface is detected; the gateway MAC is learned from the replies, as in LZR.

One target per line, as `ip;port` (LZR's format), `ip;port;hostname`, `ip:port` (IPv4) or `[ip]:port` (IPv6):
```
1.1.1.1;1234
1.1.1.1;443;www.example.org
2.2.2.2:80
[2001:db8::1]:22
```
The hostname is sent as TLS SNI for that target.
Malformed lines are skipped and counted (`InputErrors` in the summary printed at the end) instead of stopping the run.

To scan a sample of IP:Port from ZMap's dryrun option (i.e., ZMap still determines which IP:Port we use but Ghostwire opens the connection):
```
sudo zmap --target-port=9002 -O - --source-ip=$source-ip --dryrun | sudo ./ghostwire --handshakes http -dryrun
```

### IPv6
For IPv6, you could just set the ``--ipv6`` flag, and Ghostwire will switch to IPv6 mode.

## Output

One JSON object per line, in LZR's format: existing fields keep their names and meaning. Ghostwire adds:

| Field | Content |
|---|---|
| `data_b64` | The exact bytes of the reply, base64. `data` holds the same reply as a JSON string, which is lossy for binary replies (TLS, SMB, ...); use `data_b64` to match or store them. |
| `refused` | The reply was a server turning the connection away, and the reason: `maxstartups` (OpenSSH "Exceeded MaxStartups") or `penalty` (OpenSSH "Not allowed at this time"). The `fingerprint` still names the protocol (`ssh`), which is what identification is for. |

| `hostname` | The target's hostname from the input (sent as SNI). |
| `tls_version` | For a TLS reply: the version the server chose in its ServerHello (`TLS 1.3` read from the supported_versions extension, `TLS 1.2`, ...). |
| `tls_alert` | For a TLS reply that is an alert: its name and code, for example `handshake_failure(40)`, `protocol_version(70)`, `unrecognized_name(112)`. |

`data` keeps the whole first reply segment (LZR cut it at about 970 bytes).

Captured packets are filtered in the kernel (inbound TCP that is not a pure SYN, to `-sourceIP` with `-sendSYNs`), so other traffic on the interface costs nothing.

The summary printed on stderr at the end adds `Closed` (a RST answered the SYN), `InputErrors` (input lines skipped as malformed) and `SendErrors` (packets that could not be built or sent).

## TLS probe

`tls` sends the ClientHello a current client sends: TLS 1.3 and 1.2 cipher suites (AES-GCM, ChaCha20-Poly1305) followed by a few CBC suites for old servers (no RC4 or 3DES), groups X25519, P-256 and P-384 with an X25519 key share, supported_versions TLS 1.3 to 1.0, ECDSA, RSA-PSS and PKCS#1 signature algorithms, ALPN `h2` and `http/1.1`, a random session ID. It fits in one packet (no post-quantum key share, over 1 KB on its own). LZR's hello (TLS 1.2 at most, RC4 and 3DES, no SNI or ALPN) closed the connection silently on strict stacks.

SNI: the target's hostname from the input, else `-sni <name>`, else none. Without SNI, servers that require it answer `unrecognized_name` or nothing at all; any valid name draws an answer, which is enough to identify TLS.

`tls-legacy` sends LZR's original hello, for comparison or for servers that only answer the old offer. A reply to either probe is named `tls`.

## Probing

- **`wait` listens for `-wait` seconds** (default 6, LZR's 1 s retransmission plus 5 s timeout), on its own clock: `-t`, `-rt` and `-rn` govern the other probes only.
- **HTTP-based probes (http, ipp)** send `-userAgent` (default: the current stable Chrome on Windows, updated with Chrome's major releases) and `Host:` the target's hostname from the input, else its address (IPv6 in brackets).

- **`wait` then probe on the same connection.** When the first handshake is `wait` and the server says nothing, the next probe is sent on the same open connection instead of a RST and a new SYN (nothing was sent on it, so nothing can have confused the server). A new connection is opened only after the server closes or resets. `wait` no longer sends an empty retransmission.
- **Zero-window SYN-ACKs.** SYN-cookie and DDoS front ends answer the SYN with a zero window until the real server is connected. LZR ended such targets at once as "not a real service" (and, leaving its state behind, wrote them up to three times). Ghostwire acknowledges the SYN-ACK and waits on the retransmission clock (`-rt`, one retransmission) for the window to open, then probes as usual; if it never opens, the target ends with LZR's record, once, after about 2 s. The verdict is kept per host for the run: once a host's window opened, or never did, its other ports skip the wait.
- **Closed ports.** A RST answering the SYN ends the target at once (`RST: true` in its record); LZR rejected it on its sequence check, retransmitted the SYN and waited the full timeout.
- **ACKing-firewall test (`-haf`)** runs once per host per run and its answers count for every port of the host; LZR sent the filter SYNs for every port whose first handshake failed.
- **SYNs look like a client's:** random 32-bit initial sequence number (LZR: below 65,535), MSS and SACK-permitted options (LZR: none), window 64240 on every packet (LZR echoed the server's), random IPv4 ID with DF set (LZR: 0). Window scaling and timestamps are left out on purpose. RSTs carry the exact next sequence number.

## Probes and naming

Each probe was run against a real server of its protocol (an emulator built from the specification where none is packaged: Fox, DNP3), on its standard port and on another one; the replies are kept as test fixtures in `handshakes/testdata/replies.json`.

Probes changed from LZR:
- **smb**: a well-formed SMB1 negotiate (LZR's header was 3 bytes short and servers dropped it) that also offers the SMB 2 dialects, so servers with SMB1 disabled (current Windows and Samba) answer.
- **rtsp**: `OPTIONS * RTSP/1.0` with `CSeq: 1`; servers closed LZR's `OPTIONS /` without CSeq.
- **ipp**: a Get-Printer-Attributes request with its body and Content-Length, to `/`; LZR sent neither, and servers waited for the body.

Rules changed: **x11** (LZR's never matched), **oracle** (any TNS reply header, not only the listener's refusal text), **rdp** (any connection confirm with an RDP negotiation response; LZR required Windows's exact bytes), **siemens** (the confirm must carry S7's TSAP parameters; a bare confirm is `unknown`, since old RDP servers send the same), **ipp** (a 200 of type `application/ipp`), **telnet** (0xff is no longer a negotiation byte; it matched BGP's marker), **redis** (its error lines, which echo the client's text, name Redis outright).

Every reply goes through every probe's rule. When several claim it, one name is chosen, in this order: a reply only one protocol produces (Redis's error lines); the probe that was sent, if its rule matched; the probes of `-handshakes` (or `-priorityFingerprint`) in order; LZR's pair rules (`smtp-ftp` for a bare `220` banner, `bgp` over `telnet`, `http` over `dns`, `ssh` or `ftp`, `tls` over `http`, `smtp`, `ipp` and `kubernetes` first); then a fixed list, specific protocols before generic ones. LZR wrote the joined names (`pop3-redis`) when its rules did not decide.

Not covered: BGP speakers answer only peers they accept (they then speak first, and `wait` names them); IPMI is a UDP protocol, so its TCP probe could not be tested.

## Pacing and end of run

With `-sendSYNs`, targets are released at `-rate` a second evenly, in 1 ms steps from 1,000 targets a second (10 ms below), not in one burst at the start of each second.

The run ends as soon as the input is read and no target is pending: each target got an answer or ran out of its timeouts and retransmissions. With `-sendSYNs` that can be before the `-c` cooldown has elapsed, because a target still waiting for its SYN-ACK is pending; with ZMap's output piped in, the whole cooldown is kept. If nothing changes for `-t` x handshakes x 2 seconds while targets are still pending, they are abandoned and the count is reported (LZR ended every run this way).

## Options with ZMap piped in

Without `-sendSYNs` ZMap sends the first SYN and Ghostwire takes over from its SYN-ACK:

| Option or behaviour | With ZMap piped in |
|---|---|
| `-handshakes`, `-wait`, `-t`, `-rt`, `-rn`, `-haf`, `-sni`, `-userAgent` | applied |
| hostname per target (`ip;port;hostname`) | not available: the input is ZMap's records; `-sni` still applies |
| `-rate` and pacing | not applied: ZMap paces the SYNs (`-r`, `-B`) |
| `-c` cooldown | applied in full (late SYN-ACKs come through ZMap) |
| client-like SYNs | only Ghostwire's own follow-up SYNs; the first SYN is ZMap's |
| closed ports | not seen: ZMap's `success = 1` filter passes SYN-ACKs only |
| zero-window SYN-ACKs | handled, when ZMap's output includes `window` |

Ghostwire's own follow-up SYNs (a new connection after a reset, the ACKing-firewall probes) are not paced by `-rate` in either mode.

## Flags
```
$ ./ghostwire --help

Usage of ./ghostwire:
  -cpuprofile string
    	write cpu profile to file
  -d	debug printing on
  -f string
    	json results output file name (default "default_20210227212802.json")
  -feedZGrab
    	send to zgrab ip and fingerprint
  -forceAllHandshakes
    	Complete all handshakes even if data is returned early on. This also turns off HyperACKtive filtering.
  -gatewayMac string
    	gateway MAC address xx:xx:xx:xx:xx:xx with -sendSYNs (default: the default gateway's, from the neighbour table)
  -haf int
    	number of random ephemeral probes to send to filter ACKing firewalls
  -handshakes string
    	handshakes to scan with (default "http")
  -ipv6
		Enable IPv6 support
  -memprofile string
    	write memory profile to this file
  -userAgent string
        HTTP User-Agent of the HTTP-based probes (default: current Chrome)
  -wait int
        seconds the wait probe listens for a server that speaks first (default 6)
  -sni string
        server name sent as TLS SNI when the input gives no hostname for a target (default: none)
  -queue int
    	capacity of the capture and worker queues together (0: 65,536); the timer and output queues grow as needed
  -priorityFingerprint string
    	fingerprint to prioritize when multiple match
  -pushDataOnly
    	Don't attach data to ack but rather to push only
  -rn int
    	number of data packets to re-transmit (default 1)
  -rt int
    	number of seconds until re-transmitting packet (default 1)
  -sendInterface string
    	network interface to send packets on (default: the default route's interface)
  -sendSYNs
    	will read input from stdin containing a newline-delimited list of ip:port
  -dryrun
      will read output from ZMap's "dryrun" mode (activates sendSYNs by default)
  -sourceIP string
    	source IP to send SYNs from with -sendSYNs (default: the sending interface's address)
  -t int
    	number of seconds to wait in timeout queue for last retransmission (default 5)
  -w int
    	number of worker threads for each channel (default 1)
  -rate int
        number of targets piped in per second if using sendSYNs
```

#### Caveats for specific features
Acking Firewall Filtering (-haf): If a host responds both on the expected port and on the random ephemeral port, whichever response comes first will dictate whether the host is marked as having an ACKing firewall. 

## Algorithm (inherited from LZR)

![](etc/LZRFlow.png)

## License and Copyright

Ghostwire is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Original work: Copyright 2020 The Board of Trustees of The Leland Stanford Junior University.
Modifications: Copyright 2026 Anemon.
