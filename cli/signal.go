package cli

// Signaling: the offer/answer exchange, transport-agnostic. The two
// transports are the SSH stdio pipe (up side) or local unix socket (offer
// bridge -> accept daemon) — sigConn — and the nostr relay fan (nostrFan);
// both implement sigTransport. No trickle: each side waits for ICE
// gathering to complete and sends the whole SDP in one message. The
// Attempt field correlates messages of one exchange on the async nostr
// transport (the ssh stream correlates implicitly and ignores it).

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pion/webrtc/v4"
)

// sigTransport is the bidirectional message surface an exchange runs on.
type sigTransport interface {
	send(m sigMsg) error
	recvCtx(ctx context.Context) (sigMsg, error)
	Close() error
}

type sigMsg struct {
	Type    string `json:"type"`              // offer | answer | ready | abort
	SDP     string `json:"sdp,omitempty"`     // full SDP for offer/answer
	Err     string `json:"err,omitempty"`     // human-readable abort reason
	Attempt string `json:"attempt,omitempty"` // exchange id: initiator mints, responder echoes
}

type sigConn struct {
	r *bufio.Reader
	w *bufio.Writer
	c io.Closer
}

func newSigConn(rwc io.ReadWriteCloser) *sigConn {
	return &sigConn{
		r: bufio.NewReaderSize(rwc, 16*1024),
		w: bufio.NewWriterSize(rwc, 16*1024),
		c: rwc,
	}
}

func (s *sigConn) send(m sigMsg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := s.w.Write(append(b, '\n')); err != nil {
		return err
	}
	return s.w.Flush()
}

func (s *sigConn) recv() (sigMsg, error) {
	var m sigMsg
	line, err := s.r.ReadBytes('\n')
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(line, &m); err != nil {
		return m, fmt.Errorf("bad signaling message: %w", err)
	}
	return m, nil
}

// recvCtx is recv with a deadline: a blocking read alone would hang the
// whole exchange forever (ssh pipes carry no deadlines), wedging both
// daemons past every context timeout.
func (s *sigConn) recvCtx(ctx context.Context) (sigMsg, error) {
	type res struct {
		m   sigMsg
		err error
	}
	ch := make(chan res, 1)
	go func() {
		m, err := s.recv()
		ch <- res{m, err}
	}()
	select {
	case r := <-ch:
		return r.m, r.err
	case <-ctx.Done():
		return sigMsg{}, ctx.Err()
	}
}

func (s *sigConn) Close() error { return s.c.Close() }

const sigReadyTimeout = 15 * time.Second

// signalInitiator runs the offer/answer exchange on the `up` side: send the
// offer (after gathering) and get the answer to it, apply the answer, wait
// for ICE to connect, then a final ready/ready handshake. The transport is
// closed by the caller.
func signalInitiator(ctx context.Context, c sigTransport, p *peer) error {
	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		return fmt.Errorf("create offer: %w", err)
	}
	if err := p.pc.SetLocalDescription(offer); err != nil {
		return fmt.Errorf("set local description: %w", err)
	}
	select {
	case <-p.gatherDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	sdp, err := p.signalableSDP()
	if err != nil {
		return err
	}
	ans, attempt, err := askUntilAnswered(ctx, c, sigMsg{Type: "offer", SDP: sdp})
	if err != nil {
		return err
	}
	switch ans.Type {
	case "answer":
	case "abort":
		return fmt.Errorf("peer aborted: %s", ans.Err)
	default:
		return fmt.Errorf("expected answer, got %q", ans.Type)
	}
	if err := p.pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeAnswer, SDP: ans.SDP,
	}); err != nil {
		return fmt.Errorf("set remote description: %w", err)
	}
	if err := p.waitConnected(ctx); err != nil {
		return err
	}
	if err := c.send(sigMsg{Type: "ready", Attempt: attempt}); err != nil {
		return fmt.Errorf("send ready: %w", err)
	}
	return readyHandshake(ctx, c, attempt)
}

// askUntilAnswered sends the offer and returns the answer to that very
// offer: only a message echoing the attempt id it went out under counts
// — an answer that names none names no offer of ours. On a transport
// that says so (nostr), an offer left unanswered for that transport's
// wait goes out again under a fresh attempt id — the same candidates,
// they live as long as this process. There a responder acts only on
// offers that arrive after it started listening, and without asking
// again a lost offer would cost the whole session's wait.
func askUntilAnswered(ctx context.Context, c sigTransport, offer sigMsg) (sigMsg, string, error) {
	var reask reaskTransport
	wait := time.Duration(0)
	if r, ok := c.(reaskTransport); ok {
		reask, wait = r, r.answerWait()
	}
	for again := 0; ; again++ {
		if again > 0 {
			reask.redial() // over connections made for this ask, not ten seconds old
		}
		attempt := newAttemptId()
		offer.Attempt = attempt
		if err := c.send(offer); err != nil {
			return sigMsg{}, "", fmt.Errorf("send offer: %w", err)
		}
		lg.Debug("offer sent", "attempt", attempt, "again", again, "sdp", offer.SDP)

		wctx, cancel := ctx, func() {}
		if wait > 0 {
			wctx, cancel = context.WithTimeout(ctx, wait)
		}
		ans, err := recvForAttempt(wctx, c, attempt)
		cancel()
		switch {
		case err == nil:
			return ans, attempt, nil
		case ctx.Err() != nil:
			return sigMsg{}, "", fmt.Errorf("recv answer: %w", ctx.Err())
		case wait > 0 && wctx.Err() != nil:
			lg.Warn("no answer to the offer in time, asking again", "attempt", attempt, "wait", wait)
		default:
			return sigMsg{}, "", fmt.Errorf("recv answer: %w", err)
		}
	}
}

// recvForAttempt is recvCtx until a message of the given attempt arrives.
// Anything naming another attempt is ignored: an answer to an offer of
// ours that is no longer the current one is not an answer.
//
// The deadline is checked here, not left to the transport: one that goes
// on handing over messages without waiting must not keep the exchange
// spinning past it. (A test stand-in did exactly that, and the exchange
// span forever, a warning per turn.)
func recvForAttempt(ctx context.Context, c sigTransport, attempt string) (sigMsg, error) {
	return awaitAttempt(ctx, c, attempt, true)
}

// awaitAttempt is recvCtx until a message of the given attempt arrives,
// skipping the others; with aborts false an abort of that attempt is
// skipped too. An error ends the wait, the context's included.
func awaitAttempt(ctx context.Context, c sigTransport, attempt string, aborts bool) (sigMsg, error) {
	strays := 0
	for {
		m, err := c.recvCtx(ctx)
		if err != nil {
			return sigMsg{}, err
		}
		if m.Attempt == attempt && (aborts || m.Type != "abort") {
			return m, nil
		}
		strays++
		// The transports keep these back on their own (a stream of one
		// session; the nostr fan's attempt filter) — so one showing up
		// here is a peer speaking an older protocol. The first is worth a
		// warning; a stream of them is not worth a line each.
		if strays == 1 {
			lg.Warn("message of another attempt or kind, ignored", "want", attempt, "got", m.Attempt, "type", m.Type)
		}
		if err := ctx.Err(); err != nil {
			return sigMsg{}, err
		}
	}
}

// reaskTransport is a transport an unanswered offer is asked again on:
// how long an offer waits for its answer, and a way to drop what carries
// the messages so that the next ask goes out over something new. The
// transports that serve one offer per connection (ssh) are not one.
type reaskTransport interface {
	answerWait() time.Duration
	redial()
}

// signalResponder is the responder's half for a peer that is already
// built — recvOffer and responderExchange in one. The daemons do not go
// this way: they build the peer only once the offer is in (answerOffer),
// so that the STUN pick runs then; the in-process e2e plays its peer
// through here.
func signalResponder(ctx context.Context, c sigTransport, p *peer) error {
	off, err := recvOffer(ctx, c)
	if err != nil {
		return err
	}
	return responderExchange(ctx, c, p, off)
}

// recvOffer waits for the offer message and rejects anything else.
func recvOffer(ctx context.Context, c sigTransport) (sigMsg, error) {
	off, err := c.recvCtx(ctx)
	if err != nil {
		return sigMsg{}, fmt.Errorf("recv offer: %w", err)
	}
	if off.Type != "offer" {
		return sigMsg{}, sendAbortf(c, off.Attempt, "expected offer, got %q", off.Type)
	}
	return off, nil
}

// responderExchange answers the offer and brings the link up.
func responderExchange(ctx context.Context, c sigTransport, p *peer, off sigMsg) error {
	if err := p.pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer, SDP: off.SDP,
	}); err != nil {
		return sendAbortf(c, off.Attempt, "bad offer: %v", err)
	}
	answer, err := p.pc.CreateAnswer(nil)
	if err != nil {
		return sendAbortf(c, off.Attempt, "create answer: %v", err)
	}
	if err := p.pc.SetLocalDescription(answer); err != nil {
		return sendAbortf(c, off.Attempt, "set local description: %v", err)
	}
	select {
	case <-p.gatherDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	sdp, err := p.signalableSDP()
	if err != nil {
		return sendAbortf(c, off.Attempt, "%s", err)
	}
	if err := c.send(sigMsg{Type: "answer", SDP: sdp, Attempt: off.Attempt}); err != nil {
		return fmt.Errorf("send answer: %w", err)
	}
	lg.Debug("answer sent", "attempt", off.Attempt, "sdp", sdp)
	if err := p.waitConnected(ctx); err != nil {
		return err
	}
	if err := c.send(sigMsg{Type: "ready", Attempt: off.Attempt}); err != nil {
		return fmt.Errorf("send ready: %w", err)
	}
	return readyHandshake(ctx, c, off.Attempt)
}

// signalableSDP is the local description as it leaves this process, once
// gathering is over: every candidate once (rtpComponentOnly) — and never
// one without a single candidate. ICE pairs local candidates with remote
// ones, so a side that gathered nothing can never connect: sending the
// description would only burn the whole ICE wait on a link that is dead
// by construction. That is what a candidate policy matching nothing looks
// like (--ip not assigned here, --if naming no live interface, --no-host
// with STUN not answering), so it is named here instead of being left to
// a timeout.
func (p *peer) signalableSDP() (string, error) {
	sdp := p.pc.LocalDescription().SDP
	if strings.Count(sdp, "a=candidate:") == 0 {
		return "", fmt.Errorf("no ICE candidates gathered under %q (is the address assigned, the interface up, STUN answering?)", p.pol)
	}
	return rtpComponentOnly(sdp), nil
}

// rtpComponentOnly drops the RTCP-component copy of every candidate from
// an SDP. Pion writes each candidate twice, for ICE components 1 and 2
// (RTP and RTCP) — in the same description that offers a=rtcp-mux, and
// pion itself never opens a second component: both ride the one ICE
// transport. The copies are half of the candidate bytes in the message,
// which on nostr has a relay's gift-wrap limit to fit, and carry nothing:
// a remote agent pairs candidates by address, not by component.
func rtpComponentOnly(sdp string) string {
	var out strings.Builder
	out.Grow(len(sdp))
	for _, line := range strings.SplitAfter(sdp, "\n") {
		// a=candidate:<foundation> <component> <transport> <priority> ...
		if strings.HasPrefix(line, "a=candidate:") {
			if f := strings.Fields(line); len(f) > 1 && f[1] == "2" {
				continue
			}
		}
		out.WriteString(line)
	}
	return out.String()
}

// readyHandshake waits for the peer's ready, bounded: both ICE states are
// already connected, so a missing ready must not wedge the link. A stray
// message may still surface — one for another attempt is ignored, an
// unexpected one is warned about — rather than failing a connected link.
func readyHandshake(ctx context.Context, c sigTransport, attempt string) error {
	rctx, cancel := context.WithTimeout(ctx, sigReadyTimeout)
	defer cancel()
	for {
		// The peer's ready carries our attempt; so does its abort, and
		// both end the wait here. Anything else is passed over.
		m, err := awaitAttempt(rctx, c, attempt, true)
		if err != nil {
			// Both ICE states are connected; a peer that closed its transport
			// right after sending ready — or a deadline reached while stray
			// messages kept coming — must not wedge the link.
			lg.Warn("peer ready not received; proceeding (ICE is connected)", "err", err)
			return nil
		}
		switch m.Type {
		case "ready":
			return nil
		case "abort":
			return fmt.Errorf("peer aborted: %s", m.Err)
		default:
			lg.Warn("unexpected message during ready handshake, ignored", "type", m.Type)
		}
	}
}

// sendAbortf reports an error to the peer before failing.
func sendAbortf(c sigTransport, attempt string, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	_ = c.send(sigMsg{Type: "abort", Err: msg, Attempt: attempt})
	return fmt.Errorf("%s", msg)
}
