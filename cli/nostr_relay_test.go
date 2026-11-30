package cli

// The nostr transport end to end, against a relay in process: as much of
// NIP-01 as the fan uses, so that the backlog rule can be driven where
// neither `nak` nor the public relays are at hand. A relay hands a new
// subscriber what it has stored, then EOSE, then whatever is published
// from then on — that order is what these tests are about.
//
// The relay keeps no ephemeral event — unless keepsEphemeral is set, as
// strfry keeps them five minutes — and, as strfry does, refuses one older
// than a minute: a backdated wrap would get nowhere here either.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// ephemeralMaxAge is how long after its timestamp the fake relay takes an
// ephemeral event: strfry's events.rejectEphemeralEventsOlderThanSeconds.
const ephemeralMaxAge = time.Minute

type fakeRelay struct {
	url         string
	slowAccept  time.Duration // wait this long before completing the websocket handshake
	silentAt    time.Time     // from then on nothing is processed: the blackhole a DPI leaves behind
	stalePub    string        // whose connections carry nothing after staleAfter each
	staleAfter  time.Duration
	eoses       chan string // subscription ids, as their EOSE goes out
	published   atomic.Int32
	sentBacklog atomic.Int32 // stored events handed to subscribers, all REQs together

	// keepsEphemeral: a relay that stores ephemeral events too, for a
	// while — what strfry does with calltun's wraps.
	keepsEphemeral bool

	// refuseReason: when set, no event is taken — every EVENT is answered
	// OK false with it.
	refuseReason string

	// closeReason: when set, every REQ is answered with CLOSED and it —
	// what a relay does to a filter it will not serve.
	closeReason string

	mu    sync.Mutex
	store []*nostr.Event
	subs  map[*fakeSub]*fakeConn
}

// fakeSub is one REQ in force; fakeConn is the websocket it came on.
type fakeSub struct {
	id      string
	filters nostr.Filters
}

type fakeConn struct {
	ws      *websocket.Conn
	wmu     sync.Mutex // a websocket takes one writer at a time
	subs    map[string]*fakeSub
	staleAt time.Time // from then on the connection is up and carries nothing
}

func (c *fakeConn) expired() bool { return !c.staleAt.IsZero() && time.Now().After(c.staleAt) }

func newFakeRelay() *fakeRelay {
	return &fakeRelay{eoses: make(chan string, 64), subs: map[*fakeSub]*fakeConn{}}
}

// startRelay runs a relay on a port of its own.
func startRelay(t *testing.T) *fakeRelay {
	t.Helper()
	r := newFakeRelay()
	r.listen(t, "127.0.0.1:0")
	return r
}

// listen serves on addr (port 0 for any) for the rest of the test.
func (r *fakeRelay) listen(t *testing.T, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { r.serve(req.Context(), w, req) }))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	r.url = "ws" + strings.TrimPrefix(srv.URL, "http")
}

// reserveAddr returns a loopback address whose port is free right now; a
// relay can be brought up on it later.
func reserveAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// staleFor makes every connection of one subscriber — by the key it
// subscribes for — carry traffic for only d after it subscribes, then
// nothing while it stays up: what a filtering network did live.
func (r *fakeRelay) staleFor(pub string, d time.Duration) {
	r.stalePub, r.staleAfter = pub, d
}

// dieIn makes the relay go silent after d: connections stay up, but no
// message is answered or forwarded any more.
func (r *fakeRelay) dieIn(d time.Duration) { r.silentAt = time.Now().Add(d) }

func (r *fakeRelay) serve(ctx context.Context, w http.ResponseWriter, req *http.Request) {
	if r.slowAccept > 0 {
		select {
		case <-time.After(r.slowAccept):
		case <-ctx.Done():
			return
		}
	}
	c, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.Close(websocket.StatusNormalClosure, "")
	conn := &fakeConn{ws: c, subs: map[string]*fakeSub{}}
	defer func() {
		r.mu.Lock()
		for _, sub := range conn.subs {
			delete(r.subs, sub)
		}
		r.mu.Unlock()
	}()
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		if !r.silentAt.IsZero() && time.Now().After(r.silentAt) {
			<-ctx.Done() // silent: held open, nothing answered
			return
		}
		if conn.expired() {
			<-ctx.Done() // stale: held open, nothing answered
			return
		}
		switch m := nostr.ParseMessage(string(data)).(type) {
		case *nostr.ReqEnvelope:
			sub := &fakeSub{id: m.SubscriptionID, filters: m.Filters}
			if r.closeReason != "" {
				conn.send(ctx, &nostr.ClosedEnvelope{SubscriptionID: sub.id, Reason: r.closeReason})
				continue
			}
			if conn.staleAt.IsZero() && len(m.Filters) > 0 && slices.Contains(m.Filters[0].Tags["p"], r.stalePub) {
				conn.staleAt = time.Now().Add(r.staleAfter)
			}
			r.mu.Lock()
			// The stored part, newest first, at most `limit` of it.
			sent := 0
			for i := len(r.store) - 1; i >= 0; i-- {
				if len(m.Filters) > 0 && m.Filters[0].Limit > 0 && sent >= m.Filters[0].Limit {
					break
				}
				if ev := r.store[i]; m.Filters.Match(ev) {
					sent++
					r.sentBacklog.Add(1)
					conn.send(ctx, &nostr.EventEnvelope{SubscriptionID: &sub.id, Event: *ev})
				}
			}
			conn.subs[sub.id] = sub
			r.subs[sub] = conn
			r.mu.Unlock()
			eose := nostr.EOSEEnvelope(sub.id)
			conn.send(ctx, &eose)
			r.eoses <- sub.id
		case *nostr.EventEnvelope:
			ev := m.Event
			if r.refuseReason != "" {
				conn.send(ctx, &nostr.OKEnvelope{EventID: ev.ID, OK: false, Reason: r.refuseReason})
				continue
			}
			ephemeral := nostr.IsEphemeralKind(ev.Kind)
			if ephemeral && time.Since(ev.CreatedAt.Time()) > ephemeralMaxAge {
				conn.send(ctx, &nostr.OKEnvelope{EventID: ev.ID, OK: false, Reason: "invalid: ephemeral event expired"})
				continue
			}
			r.mu.Lock()
			if !ephemeral || r.keepsEphemeral {
				r.store = append(r.store, &ev)
			}
			for sub, c := range r.subs {
				if c.expired() {
					continue
				}
				if sub.filters.MatchIgnoringTimestampConstraints(&ev) {
					c.send(ctx, &nostr.EventEnvelope{SubscriptionID: &sub.id, Event: ev})
				}
			}
			r.mu.Unlock()
			r.published.Add(1)
			conn.send(ctx, &nostr.OKEnvelope{EventID: ev.ID, OK: true})
		case *nostr.CloseEnvelope:
			r.mu.Lock()
			if sub := conn.subs[string(*m)]; sub != nil {
				delete(conn.subs, sub.id)
				delete(r.subs, sub)
			}
			r.mu.Unlock()
		}
	}
}

func (c *fakeConn) send(ctx context.Context, env nostr.Envelope) {
	b, err := json.Marshal(env)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.ws.Write(ctx, websocket.MessageText, b)
}

// awaitEOSE waits until n subscriptions have had their backlog sent off.
func (r *fakeRelay) awaitEOSE(t *testing.T, n int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case <-r.eoses:
		case <-deadline:
			t.Fatalf("only %d of %d subscriptions reached EOSE", i, n)
		}
	}
}

// awaitPublished waits until n events have been published.
func (r *fakeRelay) awaitPublished(t *testing.T, n int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for r.published.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d events published", r.published.Load(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func fanOver(t *testing.T, sk, peer string, relay *fakeRelay) *nostrFan {
	t.Helper()
	return fanOverURLs(t, sk, peer, relay.url)
}

func fanOverURLs(t *testing.T, sk, peer string, urls ...string) *nostrFan {
	t.Helper()
	f, err := newNostrFan(sk, peer, urls)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func testIdentities(t *testing.T) (skA, pubA, skB, pubB string) {
	t.Helper()
	skA, skB = nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pubA, _ = nostr.GetPublicKey(skA)
	pubB, _ = nostr.GetPublicKey(skB)
	return
}

// A live offer goes straight through and is answered and acknowledged
// both ways; a newer offer after that latches supersede on the responder.
func TestNostrRelayExchange(t *testing.T) {
	relay := startRelay(t)
	skA, pubA, skB, pubB := testIdentities(t)
	initiator := fanOver(t, skA, pubB, relay)
	responder := fanOver(t, skB, pubA, relay)
	relay.awaitEOSE(t, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o1", Attempt: "a1"}); err != nil {
		t.Fatalf("send offer: %v", err)
	}
	t0 := time.Now()
	off, err := responder.recvCtx(ctx)
	if err != nil {
		t.Fatalf("responder recv: %v", err)
	}
	if off.Attempt != "a1" {
		t.Fatalf("responder got the wrong offer: %+v", off)
	}
	if took := time.Since(t0); took > 3*time.Second {
		t.Fatalf("a live offer took %v to arrive", took)
	}

	if err := responder.send(sigMsg{Type: "answer", SDP: "ans", Attempt: "a1"}); err != nil {
		t.Fatalf("send answer: %v", err)
	}
	if ans, err := initiator.recvCtx(ctx); err != nil || ans.Type != "answer" || ans.Attempt != "a1" {
		t.Fatalf("initiator recv answer: %+v %v", ans, err)
	}
	if err := initiator.send(sigMsg{Type: "ready", Attempt: "a1"}); err != nil {
		t.Fatal(err)
	}
	if m, err := responder.recvCtx(ctx); err != nil || m.Type != "ready" {
		t.Fatalf("responder ready: %+v %v", m, err)
	}

	// A newer offer with nobody reading the responder's channel: the
	// ingest path latches supersede.
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o2", Attempt: "a2"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-responder.Superseded():
	case <-time.After(5 * time.Second):
		t.Fatal("supersede not latched after a newer offer")
	}
}

// On a relay that keeps ephemeral wraps — strfry does, for five minutes —
// offers that sat there before the responder was listening are drained and
// not acted upon; the next one, published while it listens, is — at once.
func TestNostrBacklogDrained(t *testing.T) {
	relay := startRelay(t)
	relay.keepsEphemeral = true
	skA, pubA, skB, pubB := testIdentities(t)
	initiator := fanOver(t, skA, pubB, relay)
	relay.awaitEOSE(t, 1)

	// Three asks sit on the relay, with nobody to hear them.
	for i := 0; i < 3; i++ {
		if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: fmt.Sprintf("buffered-%d", i)}); err != nil {
			t.Fatalf("send buffered offer: %v", err)
		}
	}
	responder := fanOver(t, skB, pubA, relay)
	relay.awaitEOSE(t, 1)

	// Not one of them is acted upon.
	quiet, qcancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer qcancel()
	if off, err := responder.recvCtx(quiet); err == nil {
		t.Fatalf("acted upon an offer from before the responder was listening: %+v", off)
	}

	// The next one is.
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "live"}); err != nil {
		t.Fatalf("send live offer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t0 := time.Now()
	off, err := responder.recvCtx(ctx)
	if err != nil {
		t.Fatalf("responder recv: %v", err)
	}
	if off.Attempt != "live" {
		t.Fatalf("responder got the wrong offer: %+v", off)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("a live offer took %v to arrive", took)
	}
}

// The relay refuses an ephemeral wrap older than a minute, in the words
// strfry uses. The fan's are fresh (wrapSignal), so this rule stands
// behind every exchange test here: backdate them, and they all fail.
func TestNostrRelayRefusesAStaleWrap(t *testing.T) {
	relay := startRelay(t)
	skA, _, _, pubB := testIdentities(t)
	w, err := wrapSignal(skA, pubB, sigMsg{Type: "offer", SDP: "o", Attempt: "stale"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w.CreatedAt -= 120 // what a backdated wrap would arrive as

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := nostr.RelayConnect(ctx, relay.url)
	if err != nil {
		t.Fatal(err)
	}
	err = r.Publish(ctx, w)
	if err == nil || !strings.Contains(err.Error(), "ephemeral event expired") {
		t.Fatalf("a two-minute-old wrap: %v, want it refused as expired", err)
	}
	if got := relay.published.Load(); got != 0 {
		t.Fatalf("the relay took %d events, want none", got)
	}
}

// A relay that closes the subscription — strfry master does it to a REQ
// for a kind it keeps behind NIP-42 AUTH — is given up with its reason, not
// as a subscription that merely ended.
func TestNostrRelayClosedReason(t *testing.T) {
	relay := newFakeRelay()
	relay.closeReason = "ERROR: auth-required: requested filter requires authentication"
	relay.listen(t, "127.0.0.1:0")
	skA, pubA, _, pubB := testIdentities(t)
	f := &nostrFan{sk: skA, pub: pubA, peer: pubB}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := f.readOnce(ctx, relay.url, make(chan struct{}))
	want := "subscription closed by the relay: " + relay.closeReason +
		" — the relay keeps this kind behind NIP-42 AUTH, which calltun does not do"
	if err == nil || err.Error() != want {
		t.Fatalf("readOnce came to %v, want %q", err, want)
	}
}

// On a relay that keeps no ephemeral wrap there is nothing to drain: a
// responder that comes up after asks went out is handed no backlog, only
// what is published from then on.
func TestNostrRelayKeepsNothing(t *testing.T) {
	relay := startRelay(t)
	skA, pubA, skB, pubB := testIdentities(t)
	initiator := fanOver(t, skA, pubB, relay)
	relay.awaitEOSE(t, 1)
	for i := 0; i < 3; i++ {
		if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: fmt.Sprintf("gone-%d", i)}); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	responder := fanOver(t, skB, pubA, relay)
	relay.awaitEOSE(t, 1)
	if got := relay.sentBacklog.Load(); got != 0 {
		t.Fatalf("the responder was handed %d stored events by a relay that keeps none", got)
	}

	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "live"}); err != nil {
		t.Fatalf("send live offer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	off, err := responder.recvCtx(ctx)
	if err != nil || off.Attempt != "live" {
		t.Fatalf("live offer: %+v %v", off, err)
	}
}

// Publishing leaves nothing behind: a message goes over the connections
// the fan already holds. (Each publish used to open one per relay and
// never close it — a websocket and five goroutines a message, for the
// rest of the process, which asking again multiplies.)
func TestNostrPublishLeavesNothingBehind(t *testing.T) {
	relay := startRelay(t)
	skA, _, skB, pubB := testIdentities(t)
	_ = skB
	initiator := fanOver(t, skA, pubB, relay)
	relay.awaitEOSE(t, 1)

	counted := func() int {
		time.Sleep(300 * time.Millisecond)
		runtime.GC()
		return runtime.NumGoroutine()
	}
	const sends = 6
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "warm-up"}); err != nil {
		t.Fatal(err)
	}
	before := counted()
	for i := 0; i < sends; i++ {
		if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: fmt.Sprintf("ask-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if leaked := counted() - before; leaked >= sends {
		t.Fatalf("%d goroutines stayed behind after %d publishes", leaked, sends)
	}
}

// The first message goes to the whole fan, not to whichever relay
// connected first: a daemon's first offer is ready while its readers are
// still a second or two apart. (Observed live: the first offer reached
// one relay of three, the other two "not connected".)
func TestNostrSendWaitsForConnectingRelays(t *testing.T) {
	fast := startRelay(t)
	slow := newFakeRelay()
	slow.slowAccept = 700 * time.Millisecond
	slow.listen(t, "127.0.0.1:0")
	skA, _, _, pubB := testIdentities(t)
	initiator := fanOverURLs(t, skA, pubB, fast.url, slow.url)

	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "a1"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	for name, r := range map[string]*fakeRelay{"fast": fast, "slow": slow} {
		if got := r.published.Load(); got != 1 {
			t.Fatalf("the %s relay got %d events, want the message", name, got)
		}
	}
}

// A relay that is down does not hold the message back: after the grace
// the rest carry it.
func TestNostrSendSkipsDeadRelay(t *testing.T) {
	live := startRelay(t)
	skA, _, _, pubB := testIdentities(t)
	initiator := fanOverURLs(t, skA, pubB, live.url, "ws://"+reserveAddr(t))

	t0 := time.Now()
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "a1"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if took := time.Since(t0); took > publishStraggler+3*time.Second {
		t.Fatalf("a dead relay held the message back for %v", took)
	}
	if got := live.published.Load(); got != 1 {
		t.Fatalf("the live relay got %d events, want the message", got)
	}
}

// A reader waiting out a retry backoff is woken when there is something
// to publish, and its relay gets the message — once it is back up.
func TestNostrSendWakesARetryingReader(t *testing.T) {
	live := startRelay(t)
	addr := reserveAddr(t)
	skA, _, _, pubB := testIdentities(t)
	initiator := fanOverURLs(t, skA, pubB, live.url, "ws://"+addr)
	time.Sleep(300 * time.Millisecond) // the second reader has failed its first dial and is waiting to retry
	late := newFakeRelay()
	late.listen(t, addr)

	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "a1"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := late.published.Load(); got != 1 {
		t.Fatalf("the retrying reader was not woken: its relay got %d events", got)
	}
}

// The stored part is not downloaded whole. A relay may keep ephemeral
// wraps — strfry for five minutes, one that knows nothing of the kind for
// good — and a key that has been asked at for hours has hundreds waiting
// on such a one; fetching them on each (re)connection kept the acceptor
// busy before its EOSE — for good on a throttled link — and whatever came
// in before that was drained as backlog, live offers included. One event
// is asked for, so the EOSE comes at once.
func TestNostrBacklogFetchesOnlyTheNewest(t *testing.T) {
	relay := startRelay(t)
	relay.keepsEphemeral = true
	skA, _, skB, pubB := testIdentities(t)
	initiator := fanOver(t, skA, pubB, relay)
	relay.awaitEOSE(t, 1)
	for i := 0; i < 6; i++ {
		if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: fmt.Sprintf("old-%d", i)}); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	responder := fanOver(t, skB, initiator.pub, relay)
	relay.awaitEOSE(t, 1)
	deadline := time.Now().Add(5 * time.Second)
	for relay.sentBacklog.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // whatever else the relay would send
	if got := relay.sentBacklog.Load(); got != 1 {
		t.Fatalf("the responder was handed %d stored events, want the newest one", got)
	}
	// And it hears what comes after.
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "live"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if off, err := responder.recvCtx(ctx); err != nil || off.Attempt != "live" {
		t.Fatalf("live offer: %+v %v", off, err)
	}
}

// needNoRaceDetector skips a test that drops real relay connections.
// However a connection is dropped, go-nostr's close races with its own
// writer goroutine: it cancels the context and then reads r.Connection,
// which the writer nils upon that cancel. Any disconnect — the network's
// included — takes that path; the fan drops connections on a redial, so
// that sockets do not pile up per ask. The race is the library's to fix
// (reading the connection before cancelling would do); the tests that
// drop connections run in the plain build only.
func needNoRaceDetector(t *testing.T) {
	t.Helper()
	if raceDetector {
		t.Skip("drops real connections: go-nostr's close races with its own writer goroutine, the library's to fix")
	}
}

// A test key: secret and public.
func testKey() (sk, pub string) {
	sk = nostr.GeneratePrivateKey()
	pub, _ = nostr.GetPublicKey(sk)
	return sk, pub
}

// An ask again goes out over connections made for it. The relay does
// here what a filtering network did live: a session of the initiator's
// carries traffic for a moment, then is blackholed while it stays up
// (the acceptor was on another network) — so the second ask, published
// on the first ask's connections, would only time out.
func TestNostrReaskRedials(t *testing.T) {
	needNoRaceDetector(t)
	testLog()
	useRichInterface(t)
	old := nostrAnswerWait
	nostrAnswerWait = 400 * time.Millisecond
	t.Cleanup(func() { nostrAnswerWait = old })

	skI, pubI := testKey()
	skR, pubR := testKey()
	relay := newFakeRelay()
	relay.listen(t, "127.0.0.1:0")
	relay.staleFor(pubI, 300*time.Millisecond)
	pol := &gatherPolicy{}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// The acceptor that was listening all along takes the first ask and
	// says nothing — as one that cannot reach the initiator would.
	initiator := fanOver(t, skI, pubR, relay)
	relay.awaitEOSE(t, 1)
	mute := fanOver(t, skR, pubI, relay)
	defer mute.Close()
	relay.awaitEOSE(t, 1)
	first := make(chan sigMsg, 1)
	go func() {
		off, err := mute.recvCtx(ctx)
		if err == nil {
			first <- off
		}
	}()
	offerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	initErr := make(chan error, 1)
	go func() { initErr <- signalInitiator(ctx, initiator, offerer) }()

	var asked sigMsg
	select {
	case asked = <-first:
	case <-ctx.Done():
		t.Fatal("the first ask did not arrive")
	}
	// The acceptor comes up after that: the first ask went out before it
	// started, the next one is answered.
	late := fanOver(t, skR, pubI, relay)
	defer late.Close()
	answerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer answerer.release()
	accepted := make(chan *peer, 1)
	accErr := make(chan error, 1)
	go func() {
		off, err := late.recvCtx(ctx)
		if err != nil {
			accErr <- err
			return
		}
		if off.Attempt == asked.Attempt {
			accErr <- errors.New("the late acceptor acted on the first ask")
			return
		}
		p, err := answerOffer(ctx, late, off, pol)
		if err != nil {
			accErr <- err
			return
		}
		accepted <- p
	}()
	if err := <-initErr; err != nil {
		t.Fatalf("initiator: %v", err)
	}
	select {
	case p := <-accepted:
		defer p.release()
	case err := <-accErr:
		t.Fatalf("acceptor: %v", err)
	}
}

// recordingTransport notes what the exchange sends, and passes the
// re-asking capability of the transport under it through.
type recordingTransport struct {
	sigTransport
	mu   sync.Mutex
	sent []sigMsg
}

func (r *recordingTransport) send(m sigMsg) error {
	r.mu.Lock()
	r.sent = append(r.sent, m)
	r.mu.Unlock()
	return r.sigTransport.send(m)
}

func (r *recordingTransport) answerWait() time.Duration {
	return r.sigTransport.(reaskTransport).answerWait()
}

func (r *recordingTransport) redial() { r.sigTransport.(reaskTransport).redial() }

func (r *recordingTransport) offers() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, m := range r.sent {
		if m.Type == "offer" {
			out = append(out, m.Attempt)
		}
	}
	return out
}

// The late responder — the case store-and-forward used to cover, under
// the new rule: the asks that went out before the responder was listening
// get no answer; the initiator asks again, and that ask brings the link
// up. Both ends are the real signaling code and a real PeerConnection.
func TestNostrLateResponder(t *testing.T) {
	needNoRaceDetector(t) // its re-asks redial, and a redial drops real connections
	testLog()
	useRichInterface(t)
	old := nostrAnswerWait
	nostrAnswerWait = 300 * time.Millisecond
	t.Cleanup(func() { nostrAnswerWait = old })

	relay := startRelay(t)
	skA, pubA, skB, pubB := testIdentities(t)
	pol := &gatherPolicy{}
	offerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	initiator := &recordingTransport{sigTransport: fanOver(t, skA, pubB, relay)}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	initErr := make(chan error, 1)
	go func() { initErr <- signalInitiator(ctx, initiator, offerer) }()

	// Two asks are out, with nobody listening yet.
	relay.awaitPublished(t, 2)
	responder := fanOver(t, skB, pubA, relay)
	relay.awaitEOSE(t, 1)

	t0 := time.Now()
	off, err := recvOffer(ctx, responder)
	if err != nil {
		t.Fatalf("responder recv: %v", err)
	}
	if took := time.Since(t0); took > 5*time.Second {
		t.Fatalf("the responder waited %v for an offer", took)
	}
	if asks := initiator.offers(); len(asks) < 3 || off.Attempt == asks[0] {
		t.Fatalf("acted upon a pre-listening ask: got %q of %q", off.Attempt, asks)
	}

	answerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer answerer.release()
	if _, err := answerOffer(ctx, responder, off, pol); err != nil {
		t.Fatalf("answer offer: %v", err)
	}
	if err := <-initErr; err != nil {
		t.Fatalf("initiator: %v", err)
	}
	// The answer the initiator took was to its latest ask.
	if asks := initiator.offers(); off.Attempt != asks[len(asks)-1] {
		t.Fatalf("answered %q, the initiator's latest ask is %q (asks: %q)", off.Attempt, asks[len(asks)-1], asks)
	}
}
