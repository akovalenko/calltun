package cli

// The description that leaves the process: pion writes every candidate
// into the SDP twice (ICE components 1 and 2, RTP and RTCP), and
// rtpComponentOnly drops the second copy before signaling.

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// sdpLine is one SDP line as pion emits it: the a= prefix glued to its
// value, with the line ending as it came.
func candidateLines(sdp string) []string {
	var out []string
	for _, line := range strings.SplitAfter(sdp, "\n") {
		if strings.HasPrefix(line, "a=candidate:") {
			out = append(out, line)
		}
	}
	return out
}

func nonCandidateLines(sdp string) string {
	var out strings.Builder
	for _, line := range strings.SplitAfter(sdp, "\n") {
		if !strings.HasPrefix(line, "a=candidate:") {
			out.WriteString(line)
		}
	}
	return out.String()
}

func isCandidateOfComponent(line string, component string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && strings.HasPrefix(f[0], "a=candidate:") && f[1] == component
}

// Line endings and the last unterminated line survive untouched; only
// the component-2 candidate lines go.
func TestRTPComponentOnlyShape(t *testing.T) {
	in := "v=0\r\n" +
		"a=candidate:1 1 udp 1 10.0.0.1 1 typ host\r\n" +
		"a=candidate:1 2 udp 1 10.0.0.1 1 typ host\r\n" +
		"a=sendrecv\r\n" +
		"a=candidate:2 1 udp 1 10.0.0.1 2 typ srflx raddr 0.0.0.0 rport 2\n" +
		"a=candidate:2 2 udp 1 10.0.0.1 2 typ srflx raddr 0.0.0.0 rport 2\n" +
		"a=end-of-candidates"
	want := "v=0\r\n" +
		"a=candidate:1 1 udp 1 10.0.0.1 1 typ host\r\n" +
		"a=sendrecv\r\n" +
		"a=candidate:2 1 udp 1 10.0.0.1 2 typ srflx raddr 0.0.0.0 rport 2\n" +
		"a=end-of-candidates"
	if got := rtpComponentOnly(in); got != want {
		t.Fatalf("rtpComponentOnly:\n got %q\nwant %q", got, want)
	}
	if got := rtpComponentOnly(want); got != want {
		t.Fatalf("not idempotent: %q", got)
	}
	if got := rtpComponentOnly("v=0\r\n"); got != "v=0\r\n" {
		t.Fatalf("a description without candidates changed: %q", got)
	}
}

// On a real gathered description: half the candidate lines leave, and
// they are exactly the component-1 ones, byte for byte; everything that
// is not a candidate line is untouched.
func TestSDPWithoutRTCPComponent(t *testing.T) {
	testLog()
	useRichInterface(t)
	p, err := newPeer(&gatherPolicy{stun: startSTUN(t)})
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
	raw := p.pc.LocalDescription().SDP

	got := rtpComponentOnly(raw)
	rawLines, gotLines := candidateLines(raw), candidateLines(got)
	if len(rawLines) == 0 || len(rawLines) != 2*len(gotLines) {
		t.Fatalf("candidate lines: %d gathered, %d signaled; want half", len(rawLines), len(gotLines))
	}
	var rtp []string
	for _, line := range rawLines {
		if isCandidateOfComponent(line, "1") {
			rtp = append(rtp, line)
		}
	}
	if !slices.Equal(gotLines, rtp) {
		t.Fatalf("signaled candidates are not the component-1 lines:\n got %q\nwant %q", gotLines, rtp)
	}
	if a, b := nonCandidateLines(raw), nonCandidateLines(got); a != b {
		t.Fatalf("non-candidate lines changed:\n got %q\nwant %q", b, a)
	}
	t.Logf("SDP %d -> %d bytes (%d -> %d candidate lines)", len(raw), len(got), len(rawLines), len(gotLines))
}

// memTransport is one end of an in-memory signaling channel: send lands
// in the other end's inbox. Buffered, so the two sides never wait on each
// other — the ready/ready handshake writes both ways at once.
type memTransport struct {
	inbox, outbox chan sigMsg
	sent          []sigMsg // what left this end, for assertions
}

func (m *memTransport) send(msg sigMsg) error {
	m.sent = append(m.sent, msg)
	m.outbox <- msg
	return nil
}

func (m *memTransport) recvCtx(ctx context.Context) (sigMsg, error) {
	select {
	case msg := <-m.inbox:
		return msg, nil
	case <-ctx.Done():
		return sigMsg{}, ctx.Err()
	}
}

func (m *memTransport) Close() error { return nil }

func memPair() (*memTransport, *memTransport) {
	a, b := make(chan sigMsg, 16), make(chan sigMsg, 16)
	return &memTransport{inbox: a, outbox: b}, &memTransport{inbox: b, outbox: a}
}

// A description with every candidate once is a complete exchange for the
// pion on the other side: the real signaling code on both roles, over an
// in-memory channel, connects.
func TestStrippedSDPConnects(t *testing.T) {
	testLog()
	useRichInterface(t)
	pol := &gatherPolicy{stun: startSTUN(t)}
	offerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer offerer.release()
	answerer, err := newPeer(pol)
	if err != nil {
		t.Fatal(err)
	}
	defer answerer.release()

	initiator, responder := memPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- signalInitiator(ctx, initiator, offerer) }()
	go func() { errs <- signalResponder(ctx, responder, answerer) }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("exchange: %v", err)
		}
	}

	for _, end := range []struct {
		role string
		tr   *memTransport
	}{{"offer", initiator}, {"answer", responder}} {
		signaled := 0
		for _, msg := range end.tr.sent {
			if msg.Type != end.role {
				continue
			}
			signaled++
			for _, line := range candidateLines(msg.SDP) {
				if isCandidateOfComponent(line, "2") {
					t.Fatalf("%s: an RTCP copy left the process: %q", end.role, line)
				}
			}
			if n := len(candidateLines(msg.SDP)); n == 0 {
				t.Fatalf("%s: no candidates signaled", end.role)
			} else {
				t.Logf("%s: %d candidate lines, %d bytes of SDP", end.role, n, len(msg.SDP))
			}
		}
		if signaled != 1 {
			t.Fatalf("%s: sent %d times, want once", end.role, signaled)
		}
	}
}
