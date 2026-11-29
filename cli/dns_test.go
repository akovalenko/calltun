package cli

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --dns is taken out of the arguments wherever it stands, in either spelling,
// and nowhere past a bare "--" (those are ssh's own arguments).
func TestTakeDNS(t *testing.T) {
	t.Setenv(dnsEnv, "")
	for _, tc := range []struct {
		name             string
		args, wantRest   []string
		wantDNS, wantErr string
		wantFromFlag     bool
	}{
		{"none", []string{"up", "--link", "x"}, []string{"up", "--link", "x"}, "", "", false},
		{"space form", []string{"up", "--dns", "1.1.1.1", "--link", "x"}, []string{"up", "--link", "x"}, "1.1.1.1", "", true},
		{"equals form, first", []string{"--dns=1.1.1.1,8.8.8.8", "accept", "--link", "x"}, []string{"accept", "--link", "x"}, "1.1.1.1,8.8.8.8", "", true},
		{"single dash", []string{"stun-probe", "-dns", "[::1]:5353"}, []string{"stun-probe"}, "[::1]:5353", "", true},
		{"not a prefix match", []string{"up", "--dnsx", "1.1.1.1"}, []string{"up", "--dnsx", "1.1.1.1"}, "", "", false},
		{"past -- is ssh's", []string{"up", "--link", "x", "--", "--dns", "1.1.1.1", "host"},
			[]string{"up", "--link", "x", "--", "--dns", "1.1.1.1", "host"}, "", "", false},
		{"missing argument", []string{"up", "--dns"}, nil, "", "flag needs an argument", false},
		{"twice", []string{"up", "--dns", "1.1.1.1", "--dns=8.8.8.8"}, nil, "", "twice", false},
		{"empty", []string{"up", "--dns="}, nil, "", "no servers", false},
	} {
		rest, servers, fromFlag, err := takeDNS(tc.args)
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: takeDNS(%q) error = %v, want one containing %q", tc.name, tc.args, err, tc.wantErr)
			}
			continue
		case err != nil:
			t.Errorf("%s: takeDNS(%q): %v", tc.name, tc.args, err)
			continue
		}
		if !slices.Equal(rest, tc.wantRest) || servers != tc.wantDNS || fromFlag != tc.wantFromFlag {
			t.Errorf("%s: takeDNS(%q) = %q, %q, %v; want %q, %q, %v",
				tc.name, tc.args, rest, servers, fromFlag, tc.wantRest, tc.wantDNS, tc.wantFromFlag)
		}
	}
}

// CALLTUN_DNS stands in for the flag, and loses to it.
func TestTakeDNSEnv(t *testing.T) {
	t.Setenv(dnsEnv, " 9.9.9.9,1.0.0.1 ")
	if _, servers, fromFlag, err := takeDNS([]string{"version"}); err != nil || servers != "9.9.9.9,1.0.0.1" || fromFlag {
		t.Errorf("env: takeDNS = %q, %v, %v", servers, fromFlag, err)
	}
	if _, servers, fromFlag, err := takeDNS([]string{"--dns", "1.1.1.1", "version"}); err != nil || servers != "1.1.1.1" || !fromFlag {
		t.Errorf("flag over env: takeDNS = %q, %v, %v", servers, fromFlag, err)
	}
}

// Server spellings: a bare IPv6 literal too. A name is refused — the resolver
// cannot resolve its own server.
func TestDNSAddrs(t *testing.T) {
	for _, tc := range []struct {
		in, wantErr string
		want        []string
	}{
		{"1.1.1.1", "", []string{"1.1.1.1:53"}},
		{"1.1.1.1:5353, 8.8.8.8", "", []string{"1.1.1.1:5353", "8.8.8.8:53"}},
		{"2001:4860:4860::8888", "", []string{"[2001:4860:4860::8888]:53"}},
		{"[::1]:5353", "", []string{"[::1]:5353"}},
		{"dns.google", "not an IP address", nil},
		{"1.1.1.1:notaport", "notaport", nil},
		{" , ", "no servers", nil},
	} {
		got, err := dnsAddrs(tc.in)
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("dnsAddrs(%q) error = %v, want one containing %q", tc.in, err, tc.wantErr)
			}
		case err != nil:
			t.Errorf("dnsAddrs(%q): %v", tc.in, err)
		case !slices.Equal(got, tc.want):
			t.Errorf("dnsAddrs(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// fakeDNS answers A questions from its records and counts what it is asked.
type fakeDNS struct {
	addr    string
	records map[string]net.IP
	queries atomic.Int32
	conn    net.PacketConn
}

// startFakeDNS serves records (name without the final dot) on a loopback
// port. Any other name is answered "no error, no records"; AAAA questions
// get no records.
func startFakeDNS(t *testing.T, records map[string]net.IP) *fakeDNS {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{addr: conn.LocalAddr().String(), records: records, conn: conn}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, asker, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			f.queries.Add(1)
			q := buf[:n]
			// The question: a header, the name, then type and class.
			off := 12
			var name strings.Builder
			for off < len(q) && q[off] != 0 {
				end := off + 1 + int(q[off])
				if end > len(q) {
					break
				}
				name.Write(q[off+1 : end])
				name.WriteByte('.')
				off = end
			}
			off++
			if off+4 > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[off : off+2])
			off += 4
			resp := append([]byte(nil), q[:off]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180) // response, recursion available
			if ip := f.records[strings.TrimSuffix(name.String(), ".")]; qtype == 1 && ip != nil {
				ip = ip.To4()
				binary.BigEndian.PutUint16(resp[6:8], 1)    // one answer
				resp = append(resp, 0xc0, 0x0c)             // the question's name
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // A, IN
				resp = append(resp, 0, 0, 0, 0)             // no TTL worth keeping
				resp = append(resp, 0, 4)
				resp = append(resp, ip...)
			}
			_, _ = conn.WriteTo(resp, asker)
		}
	}()
	return f
}

// deadUDPPort returns a loopback UDP port nothing listens on: a question
// sent there is answered with silence.
func deadUDPPort(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	conn.Close()
	return addr
}

// useDNS does for a test what Main does for the process: take --dns out of
// args, and resolve through the servers it names. The resolver is put back
// when the test ends.
func useDNS(t *testing.T, args ...string) {
	t.Helper()
	t.Setenv(dnsEnv, "")
	rest, servers, _, err := takeDNS(args)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != len(args)-2 || servers == "" {
		t.Fatalf("takeDNS(%q) left %q, servers %q", args, rest, servers)
	}
	addrs, err := dnsAddrs(servers)
	if err != nil {
		t.Fatal(err)
	}
	prev := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = prev })
	setResolver(addrs)
}

// lookupA resolves name through the process resolver and returns the
// addresses it got and how long that took.
func lookupA(t *testing.T, name string) ([]string, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	started := time.Now()
	got, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		t.Fatalf("LookupHost(%q): %v", name, err)
	}
	return got, time.Since(started)
}

// A lookup goes to the given servers, in a real DNS exchange on loopback. A
// silent server first in the list costs one step — and only the first time:
// after another server answered, it is asked last.
func TestResolverGoesToGivenServers(t *testing.T) {
	const name = "calltun.test."
	answer := net.IPv4(192, 0, 2, 7).To4()
	live := startFakeDNS(t, map[string]net.IP{"calltun.test": answer})
	useDNS(t, "up", "--dns", deadUDPPort(t)+","+live.addr)

	if got, took := lookupA(t, name); !slices.Contains(got, answer.String()) || took < dnsStep {
		t.Errorf("first lookup = %q in %v, want %s and at least one step (%v)", got, took, answer, dnsStep)
	}
	if got, took := lookupA(t, name); !slices.Contains(got, answer.String()) || took >= dnsStep {
		t.Errorf("second lookup = %q in %v: the silent server was given its step again", got, took)
	}
}

// The server that answered leads; the ones asked before it go last for a
// while; the rest keep their order. A server of the other address family is
// not part of the exchange at all.
func TestDNSPoolOrder(t *testing.T) {
	p := &dnsPool{lag: make([]time.Time, 4)}
	for _, a := range []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "[2001:db8::1]:53"} {
		udp, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			t.Fatal(err)
		}
		p.servers = append(p.servers, udp)
	}
	check := func(fam string, want []int) {
		t.Helper()
		if got := p.order(fam); !slices.Equal(got, want) {
			t.Fatalf("order(%s) = %v, want %v", fam, got, want)
		}
	}
	check("udp4", []int{0, 1, 2})
	check("udp6", []int{3})
	p.answered([]int{0, 1}, 1) // 0 was asked first and lost to 1
	check("udp4", []int{1, 2, 0})
	p.answered([]int{1}, 1) // 1 keeps the lead
	check("udp4", []int{1, 2, 0})
	p.lag[0] = time.Time{} // 0's time in the back is over
	check("udp4", []int{1, 0, 2})
	p.answered([]int{1, 0, 2}, 2) // both lost to the last one
	check("udp4", []int{2, 0, 1})
}

// A server that answers within its step keeps the question to itself; when
// it falls silent, the next one is asked one step later and leads from then on.
func TestResolverExchangeAsksInTurn(t *testing.T) {
	const name = "calltun.test."
	first := startFakeDNS(t, map[string]net.IP{"calltun.test": net.IPv4(192, 0, 2, 1).To4()})
	second := startFakeDNS(t, map[string]net.IP{"calltun.test": net.IPv4(192, 0, 2, 2).To4()})
	useDNS(t, "up", "--dns", first.addr+","+second.addr)

	if got, _ := lookupA(t, name); !slices.Contains(got, "192.0.2.1") {
		t.Fatalf("lookup = %q, want the first server's address", got)
	}
	if asked := second.queries.Load(); asked != 0 {
		t.Fatalf("the second server was asked %d times though the first answered", asked)
	}

	first.conn.Close() // silence from now on
	if got, _ := lookupA(t, name); !slices.Contains(got, "192.0.2.2") {
		t.Fatalf("lookup = %q, want the second server's address once the first is silent", got)
	}
	if asked := second.queries.Load(); asked != 2 { // A and AAAA, once each
		t.Fatalf("the second server was asked %d times in all, want 2", asked)
	}
}

// --dns reaches the two places calltun resolves names on its own: the STUN
// pick (a hostname in the STUN list) and the nostr fan (a hostname in a relay
// URL). Both names exist only in the given server, so a wrong resolver fails
// both.
func TestDNSFlagReachesSTUNAndRelays(t *testing.T) {
	testLog()
	loop := net.IPv4(127, 0, 0, 1).To4()
	dns := startFakeDNS(t, map[string]net.IP{
		"stun.calltun.test":  loop,
		"relay.calltun.test": loop,
	})
	useDNS(t, "up", "--dns", dns.addr)

	live := newFakeSTUN()
	live.v4 = net.ParseIP("203.0.113.9")
	ipURL := live.serve(t, "udp4", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(ipURL, "stun:"))
	byName := "stun:stun.calltun.test:" + port
	// Two entries: a list of one is an explicit choice and is not resolved at all.
	q := pick(t, &gatherPolicy{stun: []string{deadSTUN(t), byName}, noIPv6: true})
	if !slices.Equal(q.stun, []string{ipURL}) {
		t.Fatalf("STUN pick through --dns handed pion %q, want %q", q.stun, ipURL)
	}

	relay := startRelay(t)
	sk, pub := testKey()
	url := strings.Replace(relay.url, "127.0.0.1", "relay.calltun.test", 1)
	// Behind an HTTP proxy a dial by name goes to the proxy, whatever the
	// name resolves to; nothing here would test the resolver.
	if req, _ := http.NewRequest("GET", "http://"+strings.TrimPrefix(url, "ws://"), nil); req != nil {
		if proxy, _ := http.ProxyFromEnvironment(req); proxy != nil {
			t.Skipf("%s is dialed through the proxy %s here", url, proxy)
		}
	}
	fan := fanOverURLs(t, sk, pub, url)
	relay.awaitEOSE(t, 1)
	fan.Close()
}
