package cli

// The offer/answer exchange as a request with an identity: only the answer
// to the offer just sent counts, whoever delivers whatever else; and on a
// transport where an offer can go missing, an unanswered offer is asked
// again.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// The answer that counts is the one to the offer just sent. Messages
// naming another attempt are ignored wherever they turn up — before the
// answer, or between the answer and the ready — not acted upon: a stale
// answer is not an SDP to apply, a stale abort is not a reason to fail.
func TestAnswerMustMatchTheOffer(t *testing.T) {
	testLog()
	useRichInterface(t)
	offerer, err := newPeer(&gatherPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	answerer, err := newPeer(&gatherPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer answerer.release()

	initiator, responder := memPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exchanged := make(chan error, 1)
	go func() {
		off, err := recvOffer(ctx, responder)
		if err != nil {
			exchanged <- err
			return
		}
		// For offers long gone.
		responder.send(sigMsg{Type: "answer", Attempt: "another-attempt", SDP: "not an sdp"})
		responder.send(sigMsg{Type: "abort", Attempt: "yet-another", Err: "for an offer that is long gone"})
		// The real answer, as responderExchange makes it.
		if err := answerer.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: off.SDP}); err != nil {
			exchanged <- err
			return
		}
		answer, err := answerer.pc.CreateAnswer(nil)
		if err != nil {
			exchanged <- err
			return
		}
		if err := answerer.pc.SetLocalDescription(answer); err != nil {
			exchanged <- err
			return
		}
		select {
		case <-answerer.gatherDone:
		case <-ctx.Done():
			exchanged <- ctx.Err()
			return
		}
		sdp, err := answerer.signalableSDP()
		if err != nil {
			exchanged <- err
			return
		}
		if err := responder.send(sigMsg{Type: "answer", SDP: sdp, Attempt: off.Attempt}); err != nil {
			exchanged <- err
			return
		}
		// And one more stray, landing while the initiator waits for ICE.
		responder.send(sigMsg{Type: "abort", Attempt: "stale-too", Err: "between the answer and the ready"})
		if err := answerer.waitConnected(ctx); err != nil {
			exchanged <- err
			return
		}
		if err := responder.send(sigMsg{Type: "ready", Attempt: off.Attempt}); err != nil {
			exchanged <- err
			return
		}
		exchanged <- readyHandshake(ctx, responder, off.Attempt)
	}()

	if err := signalInitiator(ctx, initiator, offerer); err != nil {
		t.Fatalf("initiator: %v", err)
	}
	if err := <-exchanged; err != nil {
		t.Fatalf("responder: %v", err)
	}
}

// chatterTransport ignores the deadline and goes on handing over
// messages of another attempt — up to a bound, so that a regression shows
// as a failure and not as a machine out of memory. (The exchange once
// spun forever on a stand-in like this, a warning per turn: megabytes of
// log a second, for as long as nobody looked.)
type chatterTransport struct{ left int }

func (c *chatterTransport) send(sigMsg) error { return nil }

func (c *chatterTransport) recvCtx(context.Context) (sigMsg, error) {
	if c.left <= 0 {
		return sigMsg{}, errors.New("chatter exhausted: the exchange never reached its deadline")
	}
	c.left--
	return sigMsg{Type: "answer", Attempt: "not-ours", SDP: "x"}, nil
}

func (c *chatterTransport) Close() error { return nil }

// The exchange keeps its own deadline: a transport that keeps talking
// past it does not keep the exchange spinning.
func TestExchangeKeepsItsOwnDeadline(t *testing.T) {
	testLog()
	useRichInterface(t)
	offerer, err := newPeer(&gatherPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	// Enough messages to outlast the deadline at any speed the loop can
	// turn at, and few enough for the failure to come in seconds.
	const chatterBudget = 200_000_000
	chatter := &chatterTransport{left: chatterBudget}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	err = signalInitiator(ctx, chatter, offerer)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the session's deadline, got %v (%d messages taken)", err, chatterBudget-chatter.left)
	}
	if took := time.Since(t0); took > 3*time.Second {
		t.Fatalf("the exchange outlived its deadline by %v", took)
	}
	if chatter.left >= chatterBudget {
		t.Fatal("the transport never got to talk")
	}
}

// scriptedTransport takes every send and answers with an abort once it
// has seen answerOn offers — under the attempt of the last one, unless
// told to leave the attempt out.
type scriptedTransport struct {
	wait      time.Duration
	answerOn  int
	noAttempt bool // answer without echoing the attempt
	mu        sync.Mutex
	offers    []sigMsg
	armed     chan struct{}
	once      sync.Once
	nonOffers int
	redials   int
}

func newScripted(wait time.Duration, answerOn int) *scriptedTransport {
	return &scriptedTransport{wait: wait, answerOn: answerOn, armed: make(chan struct{})}
}

func (s *scriptedTransport) send(m sigMsg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Type != "offer" {
		s.nonOffers++
		return nil
	}
	s.offers = append(s.offers, m)
	if len(s.offers) == s.answerOn {
		s.once.Do(func() { close(s.armed) })
	}
	return nil
}

func (s *scriptedTransport) recvCtx(ctx context.Context) (sigMsg, error) {
	select {
	case <-s.armed:
	case <-ctx.Done():
		return sigMsg{}, ctx.Err()
	}
	s.mu.Lock()
	last := s.offers[len(s.offers)-1].Attempt
	s.mu.Unlock()
	m := sigMsg{Type: "abort", Err: "enough"}
	if !s.noAttempt {
		m.Attempt = last
	}
	return m, nil
}

func (s *scriptedTransport) Close() error { return nil }

func (s *scriptedTransport) answerWait() time.Duration { return s.wait }

// redial is what a re-asking transport does before asking again.
func (s *scriptedTransport) redial() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redials++
}

// An offer left unanswered is asked again under a fresh attempt id — the
// same SDP, the candidates are alive — and the answer to the latest ask
// is the one taken.
func TestOfferAskedAgainWhileUnanswered(t *testing.T) {
	testLog()
	useRichInterface(t)
	offerer, err := newPeer(&gatherPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	scripted := newScripted(40*time.Millisecond, 3)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = signalInitiator(ctx, scripted, offerer)
	if err == nil || !strings.Contains(err.Error(), "peer aborted: enough") {
		t.Fatalf("want the third ask's abort back, got %v", err)
	}
	if len(scripted.offers) != 3 {
		t.Fatalf("asked %d times, want 3", len(scripted.offers))
	}
	seen := map[string]bool{}
	for i, offer := range scripted.offers {
		if offer.Attempt == "" || seen[offer.Attempt] {
			t.Fatalf("ask %d has an empty or repeated attempt id %q", i+1, offer.Attempt)
		}
		seen[offer.Attempt] = true
		if offer.SDP != scripted.offers[0].SDP {
			t.Fatalf("ask %d carries a different SDP", i+1)
		}
	}
	// Nothing but the offer goes out before an answer: no ready, no abort.
	if scripted.nonOffers != 0 {
		t.Fatalf("%d non-offer messages left while unanswered", scripted.nonOffers)
	}
	// And every ask but the first went out over connections made for it.
	if scripted.redials != len(scripted.offers)-1 {
		t.Fatalf("%d redials for %d asks: one before each ask but the first", scripted.redials, len(scripted.offers))
	}
}

// The exchange itself insists on the attempt, not only the transport: an
// answer that names none is not an answer either, and asking goes on.
func TestAnswerWithoutAttemptIsNotAnAnswer(t *testing.T) {
	testLog()
	useRichInterface(t)
	offerer, err := newPeer(&gatherPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	scripted := newScripted(30*time.Millisecond, 1)
	scripted.noAttempt = true

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	err = signalInitiator(ctx, scripted, offerer)
	if err == nil || !strings.Contains(err.Error(), "recv answer") {
		t.Fatalf("want the session's deadline after ignoring the nameless answer, got %v", err)
	}
	if len(scripted.offers) < 2 {
		t.Fatalf("asked %d times: a nameless answer must not end the asking", len(scripted.offers))
	}
}
