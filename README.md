# calltun

A point-to-point link between two hosts over WebRTC, carrying IP packets
(or Ethernet frames in tap mode) **inside the payload of real RTP**, so the
flow looks like a video call on the wire. A modest weron counterpart with
three deliberate differences:

- **signaling is peer-to-peer over SSH** (possibly via tor — that is just
  an ssh_config alias, calltun knows nothing about tor), **or over nostr**
  (ephemeral DMs through a fan of public relays) — no signaling server
  either way;
- **no TURN, ever** — the link lives when UDP hole punching works and dies
  (systemd restarts it) when it does not;
- **media, not data channels**: after the DTLS handshake the wire carries
  only RTP/RTCP plus ICE consent checks, exactly like a call. Data-channel
  traffic (weron's transport) is a pure DTLS stream — distinguishable from
  a call by the first byte of every packet (RFC 7983 demux: DTLS 20–63,
  RTP/RTCP 128–191), no decryption needed.

The tunnel device is created and configured **externally** (ifupdown /
iproute2): calltun attaches to an existing persistent TUN/TAP and never
touches addresses, routes or MTU. Peer authentication comes free: the SDP
travels over SSH, so the DTLS fingerprint arrives without a MITM surface.

## Signaling over nostr (second transport)

`--nostr PEER --nostr-key FILE` on `up`/`accept` (xor with `--ssh`)
switches signaling to public nostr relays: offer/answer ride inside
nostr gift wraps (NIP-59) — the ephemeral ones, kind 21059 — so on the
wire they are nostr DM traffic; the inner rumor kind (21124) is visible
only to the peer. Both sides configure each other's key
(`calltun nostr-keygen FILE` mints one: the secret key goes to the file,
and its public key, an npub, is printed — the value for the other side's
`--nostr`), which authenticates the exchange — the seal inside a wrap is
signed by the sender's real key, checked on unwrap; no MITM surface, same
as SSH. Relays never sync with each other, so every message is published
to ALL configured relays and read from whichever are alive (`--relays`,
default: curated public set); duplicates drop by rumor id.

The wraps are ephemeral because nothing here is store-and-forward: a
message is only good while its recipient is listening, and with the
regular kind (1059) every ask of every session stayed on every relay for
good. An ephemeral wrap is stamped with the real time — a relay that
knows the kind takes it only for a minute or so after its timestamp
(strfry, the software of the three default relays, refuses an older one
as `ephemeral event expired`), so a clock more than a minute slow leaves
a daemon unable to publish. strfry keeps an ephemeral event five minutes
by default rather than not at all, and a relay that knows nothing of the
kind keeps it like any other; calltun relies on none of it.

Offers are not store-and-forward. A relay hands a new subscriber what it
has stored, then EOSE, then whatever is published from then on; the
stored part is a backlog, and a responder drains it without acting on it
— an offer that went out before it was listening is not answered, whoever
sent it and however fresh. (The same holds after a relay reconnect.) Only
the newest stored event is asked for: nothing stored is acted upon, and a
key that has been asked at for hours has hundreds of wraps waiting on a
relay that keeps them — downloading them on each (re)connection kept a
responder busy before its EOSE, and whatever came in before that was
drained as backlog, live offers included. So the initiator asks again:
an offer left unanswered for 10 s goes out once more under a fresh
attempt id, the same candidates, until the session's deadline — and over
fresh relay connections: every ask but the first drops the initiator's
connections and makes new ones, because on a network that lets a session
to a relay live for a matter of seconds an ask over the old ones is a
publish that only times out. A responder takes the first live offer at
once — there is no settle window — and a newer one arriving mid-exchange
supersedes the zombie. In the other direction, only an answer echoing the
current attempt id is accepted, and the exchange itself enforces it: an
answer or an abort naming another attempt is ignored, whoever delivers
it. A responder that comes up late therefore costs one re-ask (about
10 s), not a session's wait — and a responder that restarts no longer
answers offers whose initiator is long gone.

Before trusting a relay from a given network, measure it there:

    calltun relay-probe [--relays LIST] [--at 1,10,20,30,60] [--window 4s]

This takes each relay through calltun's own motions on one pair of
connections — subscribe, EOSE, then a DM from a stranger's key and the
answer to it — right after connecting and again after deliberate pauses.
It is not a connect test: a network can let a TLS session to a relay live
for ten seconds and then blackhole it while the TCP connection stays up
(observed from one ISP on every public relay tried: all of a fan at once,
idle or not), and a connect-only probe passes such relays while calltun
does not. The report ends with the relays that carried an exchange at
each probe time, as a ready `--relays` value.

## Modes

- `calltun exit` (the one mode that needs the userspace build: `go build
  -tags userspace`, for gVisor) `--link NAME --tunnel-addr 10.x.y.z
  --ssh ... [-- <ssh args>]` or `--nostr PEER --nostr-key FILE` — the "clean
  box" side: one binary, no root, no TUN. Signaling is the same as in `up`,
  ssh or nostr. Frames from the link feed a gVisor netstack with address
  spoofing; TCP/UDP flows to any destination terminate in userspace and
  re-originate as real dials (tun2socks-style exit). UDP is a session NAT
  with idle expiry; ICMP is not forwarded, and neither are destinations
  inside 127/8 (gVisor drops them as martian on a non-loopback NIC, so the
  exit's own loopback services are not reachable through the link). TCP
  half-close passes through: a FIN from the peer reaches the server as a
  FIN, and the reply that follows it is not cut off. Everything after `--`
  goes to ssh verbatim (jump hosts, ports, keys) — also in `up`. Covered by
  in-process e2e (`go test -tags userspace`): a second netstack plays the
  peer over a loopback PeerConnection — 1 MiB of TCP and UDP both ways, a
  half-closed request, sessions restarted in one process.
- `calltun up --link NAME --ssh ALIAS [--offer-cmd calltun]` — initiator
  daemon: spawns `ssh ALIAS calltun offer --link NAME` per attempt,
  exchanges offer/answer (non-trickle), waits for ICE to connect, then the
  ssh session closes and the link runs standalone.
- `calltun accept --link NAME` — responder daemon: listens on
  `/run/calltun/NAME.sock`, serves one signaling session per run
  (crash-only: a new link is a fresh unit run).
- `calltun offer --link NAME` — a dumb stdio bridge run by sshd (forced
  command) between the ssh session and the accept daemon's socket.
- `calltun bench [--size 1360] [--in-flight 1,64] [--duration 2s]` — the
  data path against itself: both ends of a link in one process, over
  loopback, the tunnel device in memory. No root, no TUN device, nothing
  leaves the host — the number that compares one machine with another. One
  row per in-flight value — frames the sender may have outstanding: 1 is a
  link the network limits, more is the sender working the receiver as hard
  as it goes — with frames/s, Mbit/s, CPU per frame and cores busy. CPU
  per frame is the two ends together (a router pays one of them), and it
  barely depends on the frame's size, so the ceiling is in frames/s: small
  packets get proportionally fewer bits. Left out: the device's own reads
  and writes, the NIC driver, the kernel's slow path. Measured, 1360-byte
  frames: a Core i7-10510U moves 56 kframes/s at 23 µs a frame (1 in
  flight) and 210 kframes/s at 12.5 µs (64 in flight); one Cortex-A55
  core of an RK3588S (GOMAXPROCS=1) 12 kframes/s at 83 µs and 22
  kframes/s at 45 µs; four of them 9.5 kframes/s at 158 µs and 41
  kframes/s at 73 µs; the one MIPS 24Kc core of a 2010 router (680 MHz,
  soft float, no crypto instructions) 213 frames/s at 3.6 ms and 303
  frames/s at 2.9 ms — 1.8 and 1.3 ms with 200-byte frames, so most of
  what it pays is AES-GCM in plain Go.
- `calltun version` — print the version (set by
  `-ldflags "-X github.com/akovalenko/calltun/cli.Version=..."`).

The command line lives in package `cli`: `cli.Main(args)` takes the
arguments without `argv[0]` and returns the exit status, so a multi-call
binary can embed calltun as an applet (no `os.Exit`, no `flag.CommandLine`).
Every subcommand takes `-h`: its usage, then its flags.

Common flags: `--dev` (default `--link`), `--mode tun|tap` (default by
device-name prefix), `--stun LIST`, `--ice-timeout`, `-v`.

`--stun LIST` names candidates, not a set to use at once: pion opens a
socket of its own per STUN server and keeps a srflx candidate from each.
Before a session gathers, a probe sends one Binding request to every
server on the list — in parallel, from a single socket per address family
— and pion is handed the first to answer in each family, as an IP literal,
so what was probed is what is used. A dead or blocked server costs
nothing: it is not handed over, and gathering does not wait for it. The
default list is a built-in collection of eight servers (verified from
three ISPs; Google STUN is not among them — selectively blocked from two
of those while all other UDP flowed), `CALLTUN_STUN` overrides it for
unit-driven daemons, `none` means host candidates only, and a single
entry is an explicit choice that goes to pion as is. The same answers
tell a public host from a NAT'd one: a server that sees the host at its
own address means srflx would only restate the host candidates, and no
STUN is handed to pion at all (unless `--no-host` asked for srflx only).
`--no-if A,B` — interfaces never to gather ICE candidates on (defaults to
the served device; see "candidate exclusion" below). `CALLTUN_NO_IF` is
the env fallback for unit-driven daemons. `--if eth0` (env `CALLTUN_IF`)
pins gathering to the listed interfaces ONLY — the allowlist wins over
the exclusion list and is the robust choice for hosts running several
links (fallback tunnels on one acceptor): pinning the WAN interface
makes media loops through sibling tunnels impossible by construction.
Pin lists containing the served device are refused at startup.

The rest of the candidate knobs (up/accept/exit; each has a `CALLTUN_*`
env fallback, and for the three switches any non-empty value means on)
cut the list finer, and they compose. Every address a host carries costs
a host candidate — and, as soon as any filter is in play, a srflx
candidate per STUN server — so over nostr the list is what has to fit a
relay's gift-wrap limit:

- `--host-only` (env `CALLTUN_HOST_ONLY`) — host candidates and nothing
  else: no STUN lookup at all. For a host with a public address, where
  srflx would only restate the host candidate. Same as `--stun none`.
- `--no-host` (`CALLTUN_NO_HOST`) — the opposite: srflx only, for a NAT'd
  host whose host candidates are unreachable anyway. Needs STUN; the
  peer's own host candidates are still honored.
- `--no-ipv6` (`CALLTUN_NO_IPV6`) — no IPv6 at all: no v6 host or srflx
  candidates, and no pairing with the peer's v6 ones.
- `--ip A.B.C.D` (`CALLTUN_IP`) — this address and no other, for host and
  srflx alike. An interface with several addresses needs this, not `--if`:
  an interface pin makes pion bind a srflx socket *per address*, so the
  candidates multiply. Without `--ip` the srflx sockets are wildcard ones
  and the kernel picks the source address.

A public VM with two IPv4 and two IPv6 addresses on its WAN interface
gathers 4 host candidates plus 4 srflx per STUN server under `--if`;
`--host-only --ip A.B.C.D` leaves it with exactly one. Contradictions are
refused at startup (`--host-only` next to a STUN list, `--no-host` without
STUN, `--no-ipv6` with a v6 `--ip`), and so is — at gather time, by name —
a policy that gathers nothing. `-v` lists every candidate gathered; the
`candidates=` field of the starting line names the policy in effect.
`--forever` (up/accept/exit) — rerun the session in place on any failure:
attach to tunnel (exit: a fresh netstack), a fresh signaling exchange each
time — the units' `Restart=always` without systemd, for manual
experiments. A finished attempt is released in full, the PeerConnection
first of all: its ICE agent keeps goroutines and sockets until closed.
External SIGTERM is still a clean exit.
`CALLTUN_PIONLOG=1` — pion subsystem trace logging. `CALLTUN_FD=<n>`
(with `CALLTUN_MTU=<bytes>`) — instead of attaching a device locally,
adopt the tun/tap descriptor a privileged helper attached elsewhere and
inherited to us on exec (`nsm tunfd`, see plans/calltun.md): the daemon
then lives in the underlay namespace while the device — with its
addresses and the default route — sits inside another one.

Names are resolved through `--dns SERVERS` (any subcommand; env
`CALLTUN_DNS`): IP[:port], comma list, used in turn within one exchange — the
question goes to the first server and, while nothing comes back, to each of
the others 300 ms apart; the server that answered leads. It reaches every
name calltun resolves itself: STUN hosts, relay URLs, ssh destinations, the
dials of an exit. For hosts without /etc/resolv.conf (Android/termux); the
servers must be IP literals. On a host where netlink is denied (an unrooted
Android app) the interface list cannot be read; a session there gathers on
the addresses the routing table picks, as interfaces `route4` and `route6`.

## Deployment sketch

See `examples/`: two template units (`calltun-up@`, `calltun-accept@`), an
`/etc/network/interfaces` fragment (persistent device owned by the
`calltun` user, MTU 1360, peer subnet routed into the tunnel) and the
`restrict,command="... offer --link ct0"` authorized_keys line. The unit
ordering follows the `ssh -w` recipe (After/Wants/BindsTo on the
`.device` unit, carrier check in ExecStartPost, Restart=on-failure).

## Framing: fire-and-forget

One source frame = ONE RTP packet, no fragment ids, no reassembly, no
dedup structures. A frame larger than the budget is dropped and counted,
and the device MTU gate at attach refuses to start on a misconfigured
MTU — otherwise oversized frames would vanish silently and TCP inside
(MSS from the interface MTU) would die with no evidence. The gate
accepts MTU up to 1384 (1500 path minus outer headers, worst case); 1370
is the recommended figure — it matches wg-inside-vxlan conventions, so
migrated infra keeps its visible MTU.

This simplicity is a scar, not just a taste: the v0 fragmenter/
reassembler (u16 pkt-id, pending map, delivered-id ring) produced three
production wedges, all in the ~70-215 MB range — a done-set starving on
the id wrap at exactly 65536 frames, and stale-pending/ring cascades
freezing the link again under iperf. Telemetry finally showed pion
delivering single-fragment frames to ReadRTP while the reassembler
rejected them as duplicates. The layer's only real function — carrying
frames larger than one packet — never operates when the MTU is right.

With MTU 1360 the budget also accommodates inner IPv6 (minimum MTU
1280). Measured on the production link (lnvps <-> home, real NAT): iperf
595 MB at 111 Mbit/s completing cleanly, pings 0% loss after, counter
past 475k frames with no wraps to count anymore.

tcpdump on the media path shows `0x80` RTP headers with PT 96 (VP8's usual
payload type) and marker bits — by packet type, indistinguishable from a
VP8 video call. RTCP SR/RR flow too (part of any real call). What is NOT
imitated: pacing — a real codec sends at a steady 30–50 pps, a bulk
transfer bursts; a behavioral DPI can tell. Padding/pacing to CBR is a v2
item.

## Lessons baked into the code


- **One sequence-number discipline per SSRC.** Two writers with different
  increment-vs-send orders collide seq numbers; the peer's SRTP replay
  filter eats the data silently (pion logs `duplicated packet` only under
  trace). Symptom from hell: keepalives pass, data never does.
- **Fire-and-forget framing.** Every fragment-id / reassembly scheme is
  a state machine living across 16-bit wraps; each wrap is a wedge
  factory under loss. With a correct MTU every frame fits one packet —
  delete the machine, gate the MTU loudly.
- **ICE candidate exclusion** (`--no-if`): a candidate whose address is
  routed through a tunnel sends the media into that tunnel — on a
  same-host bench always, in a multi-hop mesh whenever the peer is
  reachable via another link. Never gather on tunnel-routed interfaces.
- **A candidate per address, a srflx per server.** Pion gathers a host
  candidate for every address of every interface it may use, and a srflx
  candidate for every (address, STUN server) once a filter is set — one
  socket of its own per server, so two servers never share a port, and a
  list handed to it as is costs a candidate per server while gathering
  waits for the dead ones (its STUN timeout, 5s). calltun races the list
  in a probe and hands it one server per family (see `--stun`). One more
  address on the WAN interface was enough to push a nostr gift wrap past
  the strictest relay's 8192 bytes; the candidate knobs cut the list, and
  `-v` shows what is left.
- **Each candidate once.** Pion writes every candidate into the SDP
  twice, for ICE components 1 and 2 — next to its own `a=rtcp-mux`, and
  it never opens a second component. calltun drops the RTCP copies before
  signaling: half of the candidate bytes, for nothing.
- **Raw fd for /dev/net/tun** (no `os.File`/netpoll), the wireguard-go
  pattern. An early bench run saw `read /dev/net/tun: not pollable` with
  another thread TCGETS2+close on the fd per strace; the os.File canary
  later passed on both go1.26.4 and go1.27.4 in the same topology, so no
  Go-version attribution survived — raw I/O stays as robustness by
  construction.

## Non-goals (v0)

No TURN/relay (by design), no built-in congestion control (like
WireGuard: a bulk UDP flow can starve the downlink), no retransmission
(v2: NACK over RTCP APP), no pacing/padding (v2), one link = one session
= one device (mesh = one pair each, external routing).
