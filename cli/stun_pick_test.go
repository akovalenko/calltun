package cli

// The STUN pick, on fake servers: what pion is handed, how fast, and
// what the answers said about the host.

import (
	"context"
	"flag"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --stun used to carry a non-empty default, which shadowed CALLTUN_STUN
// and the built-in collection: the daemons ran on that one server. The
// chain is live only while the flag's default stays empty.
func TestStunServersChain(t *testing.T) {
	for _, k := range []string{"CALLTUN_STUN"} {
		t.Setenv(k, "")
	}

	var c commonFlags
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	registerCommon(fs, &c)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if c.stun != "" {
		t.Fatalf("--stun defaults to %q: it shadows every fallback in stunServers", c.stun)
	}

	if got := stunServers("a.example,b.example:3479"); len(got) != 2 || got[0] != "stun:a.example:3478" || got[1] != "stun:b.example:3479" {
		t.Errorf("flag value: %q", got)
	}
	t.Setenv("CALLTUN_STUN", "env.example")
	if got := stunServers(""); len(got) != 1 || got[0] != "stun:env.example:3478" {
		t.Errorf("env fallback: %q", got)
	}
	t.Setenv("CALLTUN_STUN", "")
	if got := stunServers(""); !slices.Equal(got, stunURLs(joinList(defaultSTUNServers))) {
		t.Errorf("built-in collection: %q", got)
	}
	if got := stunServers("none"); len(got) != 0 {
		t.Errorf(`"none": %q`, got)
	}
	if got := stunServers("cloudflare.example"); len(got) != 1 {
		t.Errorf("the flag still wins over env and collection: %q", got)
	}
}

// pick runs pickSTUN on pol, expecting success.
func pick(t *testing.T, pol *gatherPolicy) *gatherPolicy {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q, err := pickSTUN(ctx, pol)
	if err != nil {
		t.Fatalf("pickSTUN: %v", err)
	}
	return q
}

// drainAsks returns the askers the fake server has seen so far.
func drainAsks(s *fakeSTUN) []string {
	var out []string
	for {
		select {
		case a := <-s.asks:
			out = append(out, a)
		default:
			return out
		}
	}
}

func TestPickSTUN(t *testing.T) {
	testLog()

	t.Run("host-only and a single server are not probed", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9")
		urls := live.start(t)

		none := &gatherPolicy{}
		if q := pick(t, none); q != none {
			t.Fatalf("a host-only policy came back as %q", q.stun)
		}
		one := &gatherPolicy{stun: urls[:1]}
		if q := pick(t, one); q != one {
			t.Fatalf("a single server was probed: %q", q.stun)
		}
		if asked := drainAsks(live); len(asked) != 0 {
			t.Fatalf("servers were asked (%q) with no list to probe", asked)
		}
	})

	t.Run("the first live server wins, and a dead one costs nothing", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9") // it sees a NAT in front of us
		liveURL := live.serve(t, "udp4", "127.0.0.1:0")
		pol := &gatherPolicy{stun: []string{deadSTUN(t), liveURL}, noIPv6: true, pinIP: net.ParseIP("127.0.0.2")}

		started := time.Now()
		q := pick(t, pol)
		if !slices.Equal(q.stun, []string{liveURL}) {
			t.Fatalf("pion is handed %q, want the live server alone (%s)", q.stun, liveURL)
		}
		if took := time.Since(started); took > time.Second {
			t.Fatalf("the pick took %v: a dead server must not be waited for", took)
		}
		// The pick changes the STUN list and nothing else.
		rest := *q
		rest.stun = pol.stun
		if rest.pinIP.String() != pol.pinIP.String() || rest.noIPv6 != pol.noIPv6 {
			t.Fatalf("the pick altered the rest of the policy: %q", &rest)
		}
	})

	t.Run("a name is resolved, once, and handed to pion as what it resolved to", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9")
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(live.serve(t, "udp4", "127.0.0.1:0"), "stun:"))
		byName := "stun:localhost:" + port
		q := pick(t, &gatherPolicy{stun: []string{deadSTUN(t), byName}, noIPv6: true})
		if len(q.stun) != 1 || !strings.HasPrefix(q.stun[0], "stun:127.0.0.1:") {
			t.Fatalf("%s picked %q", byName, q.stun)
		}
		if q.stun[0] == byName {
			t.Fatalf("pion is handed the name %q: it must get the address the probe talked to", byName)
		}
	})

	t.Run("a name that does not resolve is not a candidate", func(t *testing.T) {
		pol := &gatherPolicy{stun: []string{"stun:no-such-host.invalid:3478", deadSTUN(t)}, noIPv6: true}
		started := time.Now()
		if q := pick(t, pol); len(q.stun) != 0 {
			t.Fatalf("pion is handed %q", q.stun)
		}
		if took := time.Since(started); took > 2*stunPickTimeout {
			t.Fatalf("the pick took %v: resolution has its own deadline, the probe its own", took)
		}
	})

	t.Run("public address: STUN is left out", func(t *testing.T) {
		echo := newFakeSTUN()
		q := pick(t, &gatherPolicy{stun: echo.start(t)})
		if len(q.stun) != 0 {
			t.Fatalf("pion is handed %q: with no NAT, srflx would only restate the host candidates", q.stun)
		}
	})

	t.Run("public address under --no-host: kept, one per family", func(t *testing.T) {
		echo := newFakeSTUN()
		q := pick(t, &gatherPolicy{stun: echo.start(t), noHost: true})
		if len(q.stun) != 2 {
			t.Fatalf("pion is handed %q, want the v4 and the v6 winner", q.stun)
		}
	})

	t.Run("the pinned address is where the probe comes from", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9")
		urls := live.start(t)
		q := pick(t, &gatherPolicy{stun: urls, pinIP: net.ParseIP("127.0.0.2")})
		if len(q.stun) != 1 || !strings.HasPrefix(q.stun[0], "stun:127.0.0.1:") {
			t.Fatalf("a v4 pin leaves the v4 family alone; pion is handed %q", q.stun)
		}
		// Both v4 servers were asked, from the pin.
		deadline := time.Now().Add(2 * time.Second)
		var asked []string
		for len(asked) < 2 && time.Now().Before(deadline) {
			select {
			case a := <-live.asks:
				asked = append(asked, a)
			case <-time.After(10 * time.Millisecond):
			}
		}
		for _, a := range asked {
			if host, _, _ := net.SplitHostPort(a); host != "127.0.0.2" {
				t.Fatalf("asked from %s, want the pinned 127.0.0.2", a)
			}
		}
		if len(asked) != 2 {
			t.Fatalf("asked %q, want a request to each of the two v4 servers", asked)
		}
	})

	t.Run("--no-ipv6: the v6 family is not asked", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9")
		q := pick(t, &gatherPolicy{stun: live.start(t), noIPv6: true})
		if len(q.stun) != 1 || !strings.HasPrefix(q.stun[0], "stun:127.0.0.1:") {
			t.Fatalf("pion is handed %q", q.stun)
		}
		for _, a := range drainAsks(live) {
			if strings.HasPrefix(a, "[") {
				t.Fatalf("a v6 server was asked (%s) under --no-ipv6", a)
			}
		}
	})

	t.Run("per family: NAT on v4, public on v6", func(t *testing.T) {
		live := newFakeSTUN()
		live.v4 = net.ParseIP("203.0.113.9")
		q := pick(t, &gatherPolicy{stun: live.start(t)}) // the v6 server echoes: public
		if len(q.stun) != 1 || !strings.HasPrefix(q.stun[0], "stun:127.0.0.1:") {
			t.Fatalf("pion is handed %q, want the v4 winner alone", q.stun)
		}
	})

	t.Run("silent everywhere: host-only, and not enough under --no-host", func(t *testing.T) {
		pol := &gatherPolicy{stun: []string{deadSTUN(t), deadSTUN(t)}, noIPv6: true}

		started := time.Now()
		if q := pick(t, pol); len(q.stun) != 0 {
			t.Fatalf("pion is handed %q with no server answering", q.stun)
		}
		if took := time.Since(started); took < stunPickTimeout-100*time.Millisecond || took > stunPickTimeout+500*time.Millisecond {
			t.Fatalf("the pick took %v: it is bounded by the %v timeout, and waits it out", took, stunPickTimeout)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		pol = &gatherPolicy{stun: pol.stun, noIPv6: true, noHost: true}
		if _, err := pickSTUN(ctx, pol); err == nil || !strings.Contains(err.Error(), "--no-host") {
			t.Fatalf("want a refusal naming --no-host, got %v", err)
		}
	})

	t.Run("a cancelled session does not wait out the probe", func(t *testing.T) {
		pol := &gatherPolicy{stun: []string{deadSTUN(t), deadSTUN(t)}, noIPv6: true}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		started := time.Now()
		if _, err := pickSTUN(ctx, pol); err == nil || !strings.Contains(err.Error(), "cancel") {
			t.Fatalf("want the session's cancellation back, got %v", err)
		}
		if took := time.Since(started); took > time.Second {
			t.Fatalf("cancellation took %v", took)
		}
	})
}

// What the pick hands pion is what pion uses — one srflx candidate — and
// a dead server in the list costs nothing at gather time either (left to
// pion alone, it holds gathering for its 5s STUN timeout).
func TestPickedServerGathers(t *testing.T) {
	testLog()
	useRichInterface(t)
	live := newFakeSTUN()
	live.v4 = net.ParseIP("203.0.113.9")
	liveURL := live.serve(t, "udp4", "127.0.0.1:0")
	pol := &gatherPolicy{stun: []string{deadSTUN(t), liveURL}, noIPv6: true}

	started := time.Now()
	got := gatherOffer(t, pick(t, pol))
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("pick and gather took %v: pion was left waiting on the dead server", took)
	}
	want := []string{"host 127.0.0.1", "host 127.0.0.2", "srflx 203.0.113.9 from 0.0.0.0"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("candidates:\n got %q\nwant %q", got, want)
	}
}

// Both session entry points pick the server as the session starts — the
// initiator's helper and the responder's answerOffer — and what each side
// signals carries exactly one srflx.
func TestSessionsPickLiveServer(t *testing.T) {
	testLog()
	useRichInterface(t)
	live := newFakeSTUN()
	live.v4 = net.ParseIP("203.0.113.9")
	liveURL := live.serve(t, "udp4", "127.0.0.1:0")
	pol := &gatherPolicy{stun: []string{deadSTUN(t), liveURL}, noIPv6: true}

	initiator, responder := memPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	answered := make(chan *peer, 1)
	go func() {
		off, err := recvOffer(ctx, responder)
		if err != nil {
			t.Errorf("recv offer: %v", err)
			answered <- nil
			return
		}
		p, err := answerOffer(ctx, responder, off, pol)
		if err != nil {
			t.Errorf("answer offer: %v", err)
		}
		answered <- p
	}()

	started := time.Now()
	offerer, err := initiatorSession(ctx, &commonFlags{iceWait: "30s"}, initiator, nil, pol)
	if err != nil {
		t.Fatalf("initiator session: %v", err)
	}
	defer offerer.release()
	if p := <-answered; p != nil {
		defer p.release()
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("the session took %v: someone waited on the dead server", took)
	}

	for _, end := range []struct {
		role string
		tr   *memTransport
	}{{"offer", initiator}, {"answer", responder}} {
		for _, msg := range end.tr.sent {
			if msg.Type != end.role {
				continue
			}
			lines := candidateLines(msg.SDP)
			var srflx int
			for _, line := range lines {
				if strings.Contains(line, " typ srflx ") {
					srflx++
				}
			}
			if srflx != 1 {
				t.Fatalf("%s carries %d srflx candidates:\n%s", end.role, srflx, msg.SDP)
			}
		}
	}
}

// With srflx only and no server answering, the responder tells the
// initiator why instead of vanishing into an ICE wait.
func TestNoSTUNAbortsOffer(t *testing.T) {
	testLog()
	useRichInterface(t)
	pol := &gatherPolicy{stun: []string{deadSTUN(t), deadSTUN(t)}, noIPv6: true, noHost: true}

	initiator, responder := memPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	answered := make(chan error, 1)
	go func() {
		off, err := recvOffer(ctx, responder)
		if err != nil {
			answered <- err
			return
		}
		_, err = answerOffer(ctx, responder, off, pol)
		answered <- err
	}()
	offerer := mustPeer(t)
	err := signalInitiator(ctx, initiator, offerer)
	offerer.release()
	if err == nil || !strings.Contains(err.Error(), "peer aborted: STUN: none of the 2 servers answered") {
		t.Fatalf("initiator: want the peer's refusal relayed, got %v", err)
	}
	if err := <-answered; err == nil {
		t.Fatal("responder: want the pick's refusal")
	}
}

// reserveUDPPort returns a v4 loopback port that is free right now; the
// caller brings a server up on it later.
func reserveUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return port
}

// The accept daemon's session: the exchange deadline starts when the
// connection lands — an acceptor idle for longer than the whole budget
// still serves it — and so does the STUN pick, which finds a server that
// was not even up when the daemon started.
func TestServeOneAcceptAfterIdle(t *testing.T) {
	testLog()
	useRichInterface(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const budget = 500 * time.Millisecond
	// The second server comes up only after the idle wait below.
	later := "stun:127.0.0.1:" + strconv.Itoa(reserveUDPPort(t))
	pol := &gatherPolicy{stun: []string{deadSTUN(t), later}, noIPv6: true}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan *peer, 1)
	go func() {
		p, err := serveOneAccept(ctx, ln, pol, budget)
		if err != nil {
			t.Errorf("serveOneAccept: %v", err)
		}
		served <- p
	}()

	time.Sleep(3 * budget) // idle for longer than the whole exchange budget

	live := newFakeSTUN()
	live.v4 = net.ParseIP("203.0.113.9")
	if got := live.serve(t, "udp4", strings.TrimPrefix(later, "stun:")); got != later {
		t.Fatalf("the late server listens at %s, the list says %s", got, later)
	}

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	offerer := mustPeer(t)
	if err := signalInitiator(ctx, newSigConn(conn), offerer); err != nil {
		t.Fatalf("the offer of an acceptor idle %v, budget %v: %v", 3*budget, budget, err)
	}
	answerer := <-served
	offerer.release()
	if answerer == nil {
		t.Fatal("no responder peer")
	}
	defer answerer.release()

	// The pick ran when the offer landed: the answer carries the srflx of
	// the server that was not up when the acceptor started. (A gathered
	// description still has both ICE components of each candidate.)
	var srflx int
	found := false
	for _, line := range candidateLines(rtpComponentOnly(answerer.pc.LocalDescription().SDP)) {
		if strings.Contains(line, " typ srflx ") {
			srflx++
			found = strings.Contains(line, "203.0.113.9 ")
		}
	}
	if srflx != 1 || !found {
		t.Fatalf("the answer carries %d srflx candidates (found the late server: %t):\n%s", srflx, found, answerer.pc.LocalDescription().SDP)
	}
}
