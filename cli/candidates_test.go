package cli

// The candidate knobs, read off what they produce. The list of candidates
// is the whole point of the knobs (it is what travels in the SDP), so the
// test asserts that list: a peer is built under a policy, an offer is
// gathered, and the a=candidate lines of the description are compared.

import (
	"bytes"
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	"github.com/pion/webrtc/v4"
)

// candidateEnv is every environment variable the candidate knobs and STUN
// fall back on.
var candidateEnv = []string{
	"CALLTUN_NO_IF", "CALLTUN_IF", "CALLTUN_IP",
	"CALLTUN_HOST_ONLY", "CALLTUN_NO_IPV6", "CALLTUN_NO_HOST", "CALLTUN_STUN",
}

// resolveGather parses args the way a subcommand does and resolves the
// candidate policy, with no candidate variable in the environment beyond env.
func resolveGather(t *testing.T, args []string, env map[string]string, dev string) (*gatherPolicy, error) {
	t.Helper()
	for _, k := range candidateEnv {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	fs := newFlagSet("t", "")
	var c commonFlags
	registerCommon(fs, &c)
	var g gatherFlags
	g.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return g.policy(&c, dev)
}

// The flags resolve into the policy; env variables stand in for the flags
// a unit-driven daemon cannot pass; what cannot gather anything is refused
// up front instead of dying at the ICE wait.
func TestGatherPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		env      map[string]string
		dev      string
		want     string // the policy as it is logged
		withStun bool
		wantErr  string
	}{
		{name: "defaults", dev: "tun0", args: nil, want: "no-if=tun0", withStun: true},
		{name: "exit has no served device", dev: "", args: nil, want: "", withStun: true},
		{name: "--if wins over the served device", dev: "tun0", args: []string{"-if", "eth0"}, want: "if=eth0", withStun: true},
		{name: "--if names the served device", dev: "tun0", args: []string{"-if", "eth0,tun0"}, wantErr: "must not include the served device"},
		{name: "--no-if", dev: "tun0", args: []string{"-no-if", "eth9"}, want: "no-if=eth9,tun0", withStun: true},
		{name: "CALLTUN_IF", dev: "tun0", env: map[string]string{"CALLTUN_IF": "eth1"}, want: "if=eth1", withStun: true},
		{name: "CALLTUN_NO_IF", dev: "tun0", env: map[string]string{"CALLTUN_NO_IF": "eth1"}, want: "no-if=eth1,tun0", withStun: true},
		{name: "flag over env", dev: "tun0", args: []string{"-if", "eth0"}, env: map[string]string{"CALLTUN_IF": "eth1"}, want: "if=eth0", withStun: true},

		{name: "--ip", dev: "tun0", args: []string{"-ip", "203.0.113.7"}, want: "no-if=tun0 ip=203.0.113.7", withStun: true},
		{name: "CALLTUN_IP", dev: "tun0", env: map[string]string{"CALLTUN_IP": "203.0.113.7"}, want: "no-if=tun0 ip=203.0.113.7", withStun: true},
		{name: "--ip is not an address", dev: "tun0", args: []string{"-ip", "eth0"}, wantErr: `--ip "eth0": not an IP address`},

		{name: "--no-ipv6", dev: "tun0", args: []string{"-no-ipv6"}, want: "no-if=tun0 no-ipv6", withStun: true},
		{name: "CALLTUN_NO_IPV6", dev: "tun0", env: map[string]string{"CALLTUN_NO_IPV6": "1"}, want: "no-if=tun0 no-ipv6", withStun: true},
		{name: "--no-ipv6 against a v6 --ip", dev: "tun0", args: []string{"-no-ipv6", "-ip", "2001:db8::1"}, wantErr: "--no-ipv6 leaves nothing"},

		{name: "--no-host", dev: "tun0", args: []string{"-no-host"}, want: "no-if=tun0 no-host", withStun: true},
		{name: "CALLTUN_NO_HOST", dev: "tun0", env: map[string]string{"CALLTUN_NO_HOST": "1"}, want: "no-if=tun0 no-host", withStun: true},
		{name: "--no-host without STUN", dev: "tun0", args: []string{"-no-host", "-stun", "none"}, wantErr: "--no-host needs STUN"},

		{name: "--host-only", dev: "tun0", args: []string{"-host-only"}, want: "no-if=tun0 host-only"},
		{name: "CALLTUN_HOST_ONLY", dev: "tun0", env: map[string]string{"CALLTUN_HOST_ONLY": "1"}, want: "no-if=tun0 host-only"},
		{name: "--stun none is host-only", dev: "tun0", args: []string{"-stun", "none"}, want: "no-if=tun0 host-only"},
		{name: "--host-only agrees with --stun none", dev: "tun0", args: []string{"-host-only", "-stun", "none"}, want: "no-if=tun0 host-only"},
		{name: "--host-only against --stun", dev: "tun0", args: []string{"-host-only", "-stun", "stun.example:3478"}, wantErr: "--host-only contradicts"},
		{name: "--host-only against CALLTUN_STUN", dev: "tun0", args: []string{"-host-only"}, env: map[string]string{"CALLTUN_STUN": "stun.example:3478"}, wantErr: "--host-only contradicts"},
		{name: "--host-only against --no-host", dev: "tun0", args: []string{"-host-only", "-no-host"}, wantErr: "leaves no kind of candidate"},

		{name: "everything at once", dev: "tun0", args: []string{"-if", "eth0", "-ip", "203.0.113.7", "-no-ipv6", "-host-only"}, want: "if=eth0 ip=203.0.113.7 no-ipv6 host-only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := resolveGather(t, tc.args, tc.env, tc.dev)
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want an error mentioning %q, got %v (policy %q)", tc.wantErr, err, pol)
				}
			case err != nil:
				t.Fatalf("unexpected error: %v", err)
			case pol.String() != tc.want:
				t.Fatalf("policy %q, want %q", pol, tc.want)
			case (len(pol.stun) > 0) != tc.withStun:
				t.Fatalf("STUN %q, want withStun=%t", pol.stun, tc.withStun)
			}
		})
	}
}

// richNet shows pion an interface with two IPv4 addresses and an IPv6 one
// — a WAN interface with an alias, which no unprivileged test can create
// for real. The addresses are loopback ones (the whole 127/8 binds on lo);
// only the enumeration is faked.
type richNet struct {
	transport.Net
	ifaces []*transport.Interface
}

func (n *richNet) Interfaces() ([]*transport.Interface, error) { return n.ifaces, nil }

func useRichInterface(t *testing.T) {
	t.Helper()
	base, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	real, err := base.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var lo *transport.Interface
	for _, i := range real {
		if i.Flags&net.FlagLoopback != 0 {
			lo = i
		}
	}
	if lo == nil {
		t.Fatal("no loopback interface")
	}
	wan := transport.NewInterface(net.Interface{
		Index: lo.Index, MTU: lo.MTU, Name: "wan0", HardwareAddr: lo.HardwareAddr, Flags: lo.Flags,
	})
	for _, cidr := range []string{"127.0.0.1/8", "127.0.0.2/8", "::1/128"} {
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		// ParseCIDR hands back the network, masked; an interface lists
		// the address itself.
		wan.AddAddress(&net.IPNet{IP: ip, Mask: ipnet.Mask})
	}
	ifaces := []*transport.Interface{wan}

	old := settingHook
	settingHook = func(se *webrtc.SettingEngine) {
		se.SetNet(&richNet{Net: base, ifaces: ifaces})
		se.SetIncludeLoopbackCandidate(true)
	}
	t.Cleanup(func() { settingHook = old })
}

// fakeSTUN is a minimal STUN server for tests: a Binding request is
// answered with an address — the asker's own, or, for a family it is
// given, that fixed one (what a NAT in front of the asker would make of
// it). Every asker is noted on asks.
type fakeSTUN struct {
	v4, v6 net.IP // nil: echo the asker
	asks   chan string
}

func newFakeSTUN() *fakeSTUN {
	return &fakeSTUN{asks: make(chan string, 256)}
}

// start serves on 127.0.0.1 twice and on [::1] once, and returns the STUN
// URLs in that order. The two v4 entries are there to show that every
// server adds a srflx candidate of its own.
func (s *fakeSTUN) start(t *testing.T) []string {
	t.Helper()
	return []string{s.serve(t, "udp4", "127.0.0.1:0"), s.serve(t, "udp4", "127.0.0.1:0"), s.serve(t, "udp6", "[::1]:0")}
}

func (s *fakeSTUN) serve(t *testing.T, network, addr string) string {
	t.Helper()
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req stun.Message
			if err := req.UnmarshalBinary(buf[:n]); err != nil || req.Type != stun.BindingRequest {
				continue
			}
			asker := from.(*net.UDPAddr)
			select {
			case s.asks <- asker.String():
			default:
			}
			mapped := asker.IP
			if asker.IP.To4() != nil && s.v4 != nil {
				mapped = s.v4
			} else if asker.IP.To4() == nil && s.v6 != nil {
				mapped = s.v6
			}
			resp := stun.New()
			resp.SetType(stun.BindingSuccess)
			resp.TransactionID = req.TransactionID
			if err := (stun.XORMappedAddress{IP: mapped, Port: asker.Port}).AddTo(resp); err != nil {
				continue
			}
			resp.Encode()
			var wire bytes.Buffer
			_, _ = resp.WriteTo(&wire)
			_, _ = pc.WriteTo(wire.Bytes(), from)
		}
	}()
	return "stun:" + pc.LocalAddr().String()
}

// startSTUN runs an echoing fakeSTUN: every server sees the asker at its
// own address.
func startSTUN(t *testing.T) []string {
	t.Helper()
	return newFakeSTUN().start(t)
}

// deadSTUN is the URL of a v4 port nobody listens on.
func deadSTUN(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "stun:" + pc.LocalAddr().String()
	pc.Close()
	return url
}

// gatherOffer builds a peer under pol, makes an offer and returns what it
// gathered: the a=candidate lines of the description. A host candidate is
// "host <address>"; a srflx one is "srflx <mapped address> from <local
// address>", the ports being random.
func gatherOffer(t *testing.T, pol *gatherPolicy) []string {
	t.Helper()
	p, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release()
	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.pc.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	waitGathered(t, p)

	var out []string
	for _, line := range strings.Split(p.pc.LocalDescription().SDP, "\n") {
		// a=candidate:<foundation> <component> <transport> <priority> <address>
		//           <port> typ <type> [raddr <A> rport <P>] ...
		f := strings.Fields(line)
		if len(f) < 8 || !strings.HasPrefix(f[0], "a=candidate:") || f[1] != "1" {
			continue
		}
		// Pion writes every candidate twice, for components 1 and 2 alike
		// (RTP and RTCP) — with a=rtcp-mux in the same SDP. The component-1
		// lines are the candidates.
		kind := f[7] + " " + f[4]
		for i := 8; i+1 < len(f); i++ {
			if f[i] == "raddr" {
				kind += " from " + f[i+1]
			}
		}
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}

func repeat(s string, n int) []string {
	return slices.Repeat([]string{s}, n)
}

func concat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// What each knob leaves in the SDP, on one interface carrying two IPv4
// addresses and an IPv6 one, against two v4 STUN servers and a v6 one.
//
// Loopback is the one limit: pion takes ::1 for the deprecated
// IPv4-compatible form (first 12 bytes zero) and never makes a host
// candidate of it, so on loopback the family switch shows in srflx alone.
// The v6 host candidates go by the same network-type list — pion's
// localInterfaces skips every v6 address when v6 is not requested — but
// that half is for a host with a real v6 address to confirm (-v lists
// each candidate).
func TestCandidateKnobs(t *testing.T) {
	testLog()
	useRichInterface(t)
	stun := startSTUN(t)

	for _, tc := range []struct {
		name string
		pol  gatherPolicy
		want []string
	}{
		{
			// Without a filter the srflx sockets are wildcard ones: the
			// kernel picks the source address, one socket per family.
			name: "default",
			pol:  gatherPolicy{stun: stun},
			want: concat(
				[]string{"host 127.0.0.1", "host 127.0.0.2"},
				repeat("srflx 127.0.0.1 from 0.0.0.0", 2),
				[]string{"srflx ::1 from ::"},
			),
		},
		{
			name: "no-ipv6",
			pol:  gatherPolicy{stun: stun, noIPv6: true},
			want: concat(
				[]string{"host 127.0.0.1", "host 127.0.0.2"},
				repeat("srflx 127.0.0.1 from 0.0.0.0", 2),
			),
		},
		{
			name: "host-only",
			pol:  gatherPolicy{},
			want: []string{"host 127.0.0.1", "host 127.0.0.2"},
		},
		{
			// The address is pinned for host AND srflx: the STUN mapping
			// is the one seen from 127.0.0.2, not from whatever the route
			// table would pick for a wildcard socket.
			name: "ip",
			pol:  gatherPolicy{stun: stun, pinIP: net.ParseIP("127.0.0.2")},
			want: concat(
				[]string{"host 127.0.0.2"},
				repeat("srflx 127.0.0.2 from 127.0.0.2", 2),
			),
		},
		{
			// A public VM: one address, no STUN — a single candidate.
			name: "host-only + ip",
			pol:  gatherPolicy{pinIP: net.ParseIP("127.0.0.2")},
			want: []string{"host 127.0.0.2"},
		},
		{
			name: "no-host",
			pol:  gatherPolicy{stun: stun, noHost: true},
			want: concat(
				repeat("srflx 127.0.0.1 from 0.0.0.0", 2),
				[]string{"srflx ::1 from ::"},
			),
		},
		{
			name: "no-host + ip",
			pol:  gatherPolicy{stun: stun, noHost: true, pinIP: net.ParseIP("127.0.0.2")},
			want: repeat("srflx 127.0.0.2 from 127.0.0.2", 2),
		},
		{
			// An interface pin is a filter too: from then on pion binds a
			// srflx socket per address, so the candidates multiply by the
			// address count. An interface with several addresses needs
			// --ip, not --if, to get small.
			name: "if",
			pol:  gatherPolicy{stun: stun, pinIfs: []string{"wan0"}},
			want: concat(
				[]string{"host 127.0.0.1", "host 127.0.0.2"},
				repeat("srflx 127.0.0.1 from 127.0.0.1", 2),
				repeat("srflx 127.0.0.2 from 127.0.0.2", 2),
			),
		},
		{
			name: "no-if covering the only interface",
			pol:  gatherPolicy{stun: stun, excludeIfs: []string{"wan0"}},
			want: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := gatherOffer(t, &tc.pol)
			slices.Sort(tc.want)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("candidates:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// A policy that gathers nothing is a dead link by construction — ICE has
// nothing to pair with the peer's candidates — and both roles say so at
// once instead of burning the ICE wait.
func TestNoCandidatesFailsFast(t *testing.T) {
	testLog()
	useRichInterface(t)
	nowhere := &gatherPolicy{stun: startSTUN(t), pinIP: net.ParseIP("203.0.113.7")}
	const want = "no ICE candidates gathered"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	p, err := newPeer(nowhere)
	if err != nil {
		t.Fatal(err)
	}
	err = signalInitiator(ctx, &stubTransport{}, p)
	p.release()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("initiator: want an error mentioning %q, got %v", want, err)
	}

	if p, err = newPeer(nowhere); err != nil {
		t.Fatal(err)
	}
	err = responderExchange(ctx, &stubTransport{}, p, goneOffer(t))
	p.release()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("responder: want an error mentioning %q, got %v", want, err)
	}
}
