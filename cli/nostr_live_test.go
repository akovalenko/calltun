package cli

// The nostr transport against the real public relays: the part an
// in-process relay cannot stand in for — what a relay does for a
// subscriber that comes back or reconnects, how fast a wrap really
// travels. Throwaway keys, a dozen small gift wraps, the daemons' own
// sequence. Opt-in, in two halves:
//
//	CALLTUN_NOSTR_LIVE=1   go test -run TestNostrLiveE2E    # the pilot, ~15s
//	CALLTUN_NOSTR_LIVE=old go test -run TestNostrLiveOld   # ~100s
//
// The long half is an acceptor that gets its first offer a hundred
// seconds in, its subscriptions older than go-nostr's ping watchdog.

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// liveAskEvery stands in for nostrAnswerWait: the live rounds ask again
// this often while unanswered.
const liveAskEvery = 3 * time.Second

// pair is one round's worth of identities: an initiator's key and a
// responder's, each the other's peer.
type pair struct {
	skInitiator, pubInitiator string
	skResponder, pubResponder string
}

func newPair() pair {
	var p pair
	p.skInitiator, p.skResponder = nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	p.pubInitiator, _ = nostr.GetPublicKey(p.skInitiator)
	p.pubResponder, _ = nostr.GetPublicKey(p.skResponder)
	return p
}

func (p pair) initiatorFan(t *testing.T, relays []string) *nostrFan {
	return fanOverURLs(t, p.skInitiator, p.pubResponder, relays...)
}

func (p pair) responderFan(t *testing.T, relays []string) *nostrFan {
	return fanOverURLs(t, p.skResponder, p.pubInitiator, relays...)
}

// liveRelays skips unless CALLTUN_NOSTR_LIVE names this half.
func liveRelays(t *testing.T, half string) []string {
	t.Helper()
	if os.Getenv("CALLTUN_NOSTR_LIVE") != half {
		t.Skipf("set CALLTUN_NOSTR_LIVE=%s to run against the public relays", half)
	}
	testLog()
	return splitList(defaultNostrRelays)
}

// liveSeen is what the responder's half of a round came to.
type liveSeen struct {
	attempt string
	err     error
}

// answerOnce is the responder's half of a round: it answers the first
// offer it is given, under that offer's attempt.
func answerOnce(ctx context.Context, responder *nostrFan, res chan<- liveSeen) {
	off, err := responder.recvCtx(ctx)
	if err == nil {
		err = responder.send(sigMsg{Type: "answer", SDP: "a", Attempt: off.Attempt})
	}
	res <- liveSeen{off.Attempt, err}
}

// liveRound is one ask/answer round the way the initiator runs it: ask,
// wait for the answer until it is time to ask again, ask again under a
// fresh attempt id, until answered. onAsk runs after each ask went out.
// What the responder answered must be the last ask — an earlier one is
// not an answer — so the round returns how many asks it took.
func liveRound(t *testing.T, ctx context.Context, initiator *nostrFan, tag string, onAsk func(n int), res <-chan liveSeen) (took time.Duration, asks int) {
	t.Helper()
	t0 := time.Now()
	for n := 1; ; n++ {
		if time.Since(t0) > 45*time.Second {
			t.Fatalf("%s: no answer in 45s, %d asks", tag, n-1)
		}
		attempt := fmt.Sprintf("%s-%d", tag, n)
		if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: attempt}); err != nil {
			t.Fatalf("%s: send %s: %v", tag, attempt, err)
		}
		if onAsk != nil {
			onAsk(n)
		}
		wctx, cancel := context.WithTimeout(ctx, liveAskEvery)
		ans, err := initiator.recvCtx(wctx)
		cancel()
		if err == nil {
			if ans.Type != "answer" || ans.Attempt != attempt {
				t.Fatalf("%s: the initiator took %+v, want the answer to %s", tag, ans, attempt)
			}
			if seen := <-res; seen.err != nil || seen.attempt != attempt {
				t.Fatalf("%s: the responder answered %q (%v), want %s", tag, seen.attempt, seen.err, attempt)
			}
			return time.Since(t0), n
		}
		if ctx.Err() != nil {
			t.Fatalf("%s: %v", tag, ctx.Err())
		}
		if d := time.Until(t0.Add(time.Duration(n) * liveAskEvery)); d > 0 {
			time.Sleep(d)
		}
	}
}

// liveCount says how many of the fan's relays have a live connection.
func liveCount(f *nostrFan) int {
	live, _ := f.fanState()
	return live
}

// awaitLive waits until n of the fan's relays have a live connection.
func awaitLive(t *testing.T, f *nostrFan, n int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for liveCount(f) < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d relays connected", liveCount(f), n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestNostrLiveE2E is the pilot: a fresh exchange; a responder that
// comes late, after the first ask is already on the relays; a responder
// whose connections drop and come back; supersede.
func TestNostrLiveE2E(t *testing.T) {
	relays := liveRelays(t, "1")
	useRichInterface(t) // for the peers of the last round
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Both listening: the first ask is the one answered.
	p := newPair()
	initiator, responder := p.initiatorFan(t, relays), p.responderFan(t, relays)
	res := make(chan liveSeen, 1)
	go answerOnce(ctx, responder, res)
	took, asks := liveRound(t, ctx, initiator, "fresh", nil, res)
	if asks != 1 {
		t.Fatalf("fresh: %d asks", asks)
	}
	t.Logf("fresh: the first ask answered in %.1fs", took.Seconds())
	initiator.Close()
	responder.Close()

	// The responder comes late — restarted, so with new subscriptions,
	// after the first ask is already on the relays. That ask is its
	// backlog and is not answered; the next one is.
	p = newPair()
	initiator = p.initiatorFan(t, relays)
	res = make(chan liveSeen, 1)
	var late *nostrFan
	took, asks = liveRound(t, ctx, initiator, "late", func(n int) {
		if n == 1 {
			late = p.responderFan(t, relays)
			go answerOnce(ctx, late, res)
		}
	}, res)
	if asks < 2 {
		t.Fatalf("late: the ask that went out before the responder was listening was answered")
	}
	t.Logf("late: answered ask %d in %.1fs", asks, took.Seconds())
	initiator.Close()
	late.Close()

	// Connections drop and come back — the ping watchdog's close is the
	// same call — and the next ask still arrives, on the first try.
	p = newPair()
	initiator, responder = p.initiatorFan(t, relays), p.responderFan(t, relays)
	awaitLive(t, responder, len(relays))
	for _, url := range relays {
		if r := responder.conn(url); r != nil {
			_ = r.Close()
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for liveCount(responder) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	awaitLive(t, responder, len(relays))
	res = make(chan liveSeen, 1)
	go answerOnce(ctx, responder, res)
	took, asks = liveRound(t, ctx, initiator, "reconnect", nil, res)
	if asks != 1 {
		t.Fatalf("reconnect: %d asks", asks)
	}
	t.Logf("reconnect: the first ask answered in %.1fs", took.Seconds())

	// A newer offer on top of the adopted one latches supersede.
	if err := initiator.send(sigMsg{Type: "offer", SDP: "o", Attempt: "newer"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-responder.Superseded():
	case <-time.After(15 * time.Second):
		t.Fatal("supersede not latched after a newer offer")
	}
	initiator.Close()
	responder.Close()

	// The daemons' own sequence, with the real exchange code: the
	// initiator asks again (every ask but the first over connections made
	// for it), and a responder that comes up only after the first ask
	// went out answers the next one.
	p = newPair()
	old := nostrAnswerWait
	nostrAnswerWait = 3 * time.Second
	t.Cleanup(func() { nostrAnswerWait = old })
	pol := &gatherPolicy{}
	offerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	initiator = p.initiatorFan(t, relays)
	initErr := make(chan error, 1)
	t0 := time.Now()
	go func() { initErr <- signalInitiator(ctx, initiator, offerer) }()
	time.Sleep(time.Second) // the first ask is out, with nobody listening
	comer := p.responderFan(t, relays)
	accepted := make(chan error, 1)
	go func() {
		off, err := comer.recvCtx(ctx)
		if err == nil {
			var connected *peer
			if connected, err = answerOffer(ctx, comer, off, pol); err == nil {
				connected.release()
			}
		}
		accepted <- err
	}()
	if err := <-initErr; err != nil {
		t.Fatalf("re-ask: initiator: %v", err)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("re-ask: responder: %v", err)
	}
	t.Logf("re-ask: the late responder's link came up %.1fs after the initiator started", time.Since(t0).Seconds())
	initiator.Close()
	comer.Close()
}

// TestNostrLiveOld is the long half: an acceptor that has been waiting
// gets its first offer a hundred seconds in. On its own, so that the
// pilot stays short.
func TestNostrLiveOld(t *testing.T) {
	relays := liveRelays(t, "old")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	p := newPair()
	waiting := p.responderFan(t, relays)
	awaitLive(t, waiting, len(relays))
	since := time.Now()
	time.Sleep(100 * time.Second) // past go-nostr's ping watchdog: 97s
	t.Logf("after idling: %d of %d relays connected", liveCount(waiting), len(relays))
	awaitLive(t, waiting, len(relays))

	initiator := p.initiatorFan(t, relays)
	res := make(chan liveSeen, 1)
	go answerOnce(ctx, waiting, res)
	took, asks := liveRound(t, ctx, initiator, "old", nil, res)
	if asks != 1 {
		t.Fatalf("old: %d asks", asks)
	}
	t.Logf("old: the first ask answered in %.1fs, the acceptor %.0fs old", took.Seconds(), time.Since(since).Seconds())
	initiator.Close()
	waiting.Close()
}
