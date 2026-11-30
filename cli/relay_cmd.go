package cli

// calltun relay-probe: measures nostr relays the way calltun uses them —
// which is not "does it connect". Each relay is taken through the fan's
// own motions on one pair of connections: subscribe, EOSE, then a DM
// from a stranger's key and the answer to it — first right after
// connecting, and again after deliberate pauses. That is the part a
// connect-only probe misses: a network can let a TLS session to a relay
// live for a matter of seconds and then blackhole it while the TCP
// connection stays up. Observed live from one ISP (2026-11-28): ten
// seconds of traffic, then nothing in either direction, on every relay
// of a fan at once. A relay is only as good as its last exchange.
//
// A relay that answers the wrap itself with a refusal — it keeps no
// events of calltun's kind, or the clock of the prober is off — is
// reported in its own words instead of a row of empty cells.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

const (
	// relayProbeDefaultAt are the seconds after connecting at which the
	// exchange is repeated.
	relayProbeDefaultAt = "1,10,20,30,60"

	// relayProbeDefaultWindow is how long each DM is given to arrive.
	relayProbeDefaultWindow = 4 * time.Second

	// relayProbeListen bounds the wait for the relay's EOSE.
	relayProbeListen = 10 * time.Second

	// relayProbeSDPBytes is the size of the SDP the probe DMs carry:
	// that of a host-only offer, the smallest calltun sends.
	relayProbeSDPBytes = 1200
)

// relayProbe is one exchange of a relay probe: a DM at `at` after the
// connection was made, and the answer to it.
type relayProbe struct {
	at        time.Duration
	pubOK     bool          // the relay took the DM
	offerOK   bool          // ... and it reached the subscriber
	answerOK  bool          // the answer got back to the sender
	pingOK    bool          // the library's ping was answered
	pubTook   time.Duration // how long the relay took to take the DM
	offerTook time.Duration // ... to deliver it
	ansTook   time.Duration // ... to deliver the answer
}

// ok is whether the whole exchange went through: DM delivered, answer back.
func (p *relayProbe) ok() bool { return p.offerOK && p.answerOK }

// relayResult is what one relay's probe came to.
type relayResult struct {
	url    string
	err    error         // never got as far as listening
	listen time.Duration // connect, subscribe, EOSE
	probes []relayProbe
}

// aliveFor is how long after connecting the relay was last seen carrying
// a whole exchange; negative when it never did.
func (r *relayResult) aliveFor() time.Duration {
	last := time.Duration(-1)
	for i := range r.probes {
		if r.probes[i].ok() {
			last = r.probes[i].at
		}
	}
	return last
}

// worst is the slowest leg among the relay's successful exchanges.
func (r *relayResult) worst() time.Duration {
	var w time.Duration
	for i := range r.probes {
		p := &r.probes[i]
		if p.ok() {
			w = max(w, p.pubTook, p.offerTook, p.ansTook)
		}
	}
	return w
}

// verdict is the one-phrase reading of the probe.
func (r *relayResult) verdict() string {
	alive := r.aliveFor()
	switch {
	case r.err != nil:
		return "FAILED"
	case alive < 0:
		return "no exchange went through"
	case alive == r.probes[len(r.probes)-1].at:
		return fmt.Sprintf("alive through %s", alive)
	}
	// It carried exchanges up to a point and then stopped: name the gap
	// after the last good one.
	for i := len(r.probes) - 1; i > 0; i-- {
		if r.probes[i-1].ok() {
			return fmt.Sprintf("dies between %s and %s", r.probes[i-1].at, r.probes[i].at)
		}
	}
	return "dies after the first exchange"
}

func cmdRelayProbe(ctx context.Context, args []string) error {
	fs := newFlagSet("relay-probe", "[--relays LIST] [--at 1,10,20,30,60] [--window 4s]")
	var relays, at, window, size string
	var verbose bool
	fs.StringVar(&relays, "relays", defaultNostrRelays, "comma list of relay URLs to probe")
	fs.StringVar(&at, "at", relayProbeDefaultAt, "seconds after connecting at which the DM exchange is repeated (comma list, ascending)")
	fs.StringVar(&window, "window", relayProbeDefaultWindow.String(), "how long each DM is given to arrive")
	fs.StringVar(&size, "bytes", fmt.Sprint(relayProbeSDPBytes), "size of the SDP the probe DMs carry")
	fs.BoolVar(&verbose, "v", false, "per-exchange detail: every leg's time and the ping")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	initLog(false)

	urls := splitList(relays)
	if len(urls) == 0 {
		return fmt.Errorf("--relays is required")
	}
	times, err := parseRelayProbeTimes(at)
	if err != nil {
		return err
	}
	win, err := time.ParseDuration(window)
	if err != nil || win <= 0 {
		return fmt.Errorf("--window %q: want a positive duration", window)
	}
	// One exchange is given a window for the DM and another for the
	// answer: probes closer than two windows would wait on each other.
	gap := 2 * win
	for i := 1; i < len(times); i++ {
		if times[i]-times[i-1] < gap {
			return fmt.Errorf("--at %q: probes must be at least %v apart", at, gap)
		}
	}
	sdpBytes, err := strconv.Atoi(size)
	if err != nil || sdpBytes < 64 {
		return fmt.Errorf("--bytes %q: want a number of bytes, 64 or more", size)
	}
	sdp := relayProbeSDP(sdpBytes)

	results := make([]*relayResult, len(urls))
	var wg sync.WaitGroup
	for i, url := range urls {
		wg.Add(1)
		go func(i int, url string) {
			defer wg.Done()
			results[i] = probeRelay(ctx, url, times, win, sdp)
		}(i, url)
	}
	wg.Wait()

	sortRelayResults(results)
	printRelayProbe(os.Stdout, results, times, verbose)

	// For the exit status the bar is the last probe: a relay that dies
	// before it does not carry a calltun link from this network.
	for _, r := range results {
		if r.err == nil && r.aliveFor() == times[len(times)-1] {
			return nil
		}
	}
	return fmt.Errorf("no relay of %d carried an exchange %s after connecting", len(results), times[len(times)-1])
}

// sortRelayResults orders a probe best first: alive the longest, then
// the quickest.
func sortRelayResults(results []*relayResult) {
	sort.SliceStable(results, func(a, b int) bool {
		x, y := results[a], results[b]
		if x.aliveFor() != y.aliveFor() {
			return x.aliveFor() > y.aliveFor()
		}
		return x.worst() < y.worst()
	})
}

// parseRelayProbeTimes reads --at: seconds, ascending, positive.
func parseRelayProbeTimes(s string) ([]time.Duration, error) {
	var out []time.Duration
	for _, p := range splitList(s) {
		f, err := strconv.ParseFloat(p, 64)
		if err != nil || f <= 0 {
			return nil, fmt.Errorf("--at %q: want seconds", s)
		}
		d := time.Duration(f * float64(time.Second))
		if len(out) > 0 && d <= out[len(out)-1] {
			return nil, fmt.Errorf("--at %q: ascending order", s)
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--at %q: want at least one probe time", s)
	}
	return out, nil
}

// relayProbeSDP is a placeholder SDP of roughly n bytes, candidate lines
// and all, so that the probe's DMs are the size of calltun's.
func relayProbeSDP(n int) string {
	var b strings.Builder
	b.WriteString("v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n")
	for b.Len() < n {
		b.WriteString("a=candidate:1 1 udp 2130706431 192.0.2.1 40000 typ host\r\n")
	}
	return b.String()
}

// probeRelay takes one relay through calltun's own motions and returns
// what each exchange came to. Two strangers to each other — the two ends
// of a link, as the relay sees them — each on a connection of its own;
// the connections are kept for the whole probe, which is the point: a
// relay that carries the first exchange and goes quiet later is found.
func probeRelay(ctx context.Context, url string, times []time.Duration, win time.Duration, sdp string) *relayResult {
	res := &relayResult{url: url}
	skR, skS := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey() // the subscriber and the sender
	pubR, _ := nostr.GetPublicKey(skR)
	pubS, _ := nostr.GetPublicKey(skS)

	start := time.Now()
	rR, err := nostr.RelayConnect(ctx, url)
	if err != nil {
		res.err = fmt.Errorf("connect: %w", err)
		return res
	}
	rS, err := nostr.RelayConnect(ctx, url)
	if err != nil {
		res.err = fmt.Errorf("connect: %w", err)
		return res
	}
	// Subscribed as the fan subscribes. The connections are not closed
	// at the end: go-nostr's Close is its racy path, and the command
	// exits with them open.
	subscribe := func(r *nostr.Relay, pub string) (*nostr.Subscription, error) {
		return r.Subscribe(ctx, nostr.Filters{wrapFilter(pub)})
	}
	subR, err := subscribe(rR, pubR)
	if err != nil {
		res.err = fmt.Errorf("subscribe: %w", err)
		return res
	}
	subS, err := subscribe(rS, pubS)
	if err != nil {
		res.err = fmt.Errorf("subscribe: %w", err)
		return res
	}
	// The subscriber's EOSE is the relay listening, as in the fan. The
	// sender's is not waited for, and must not block the relay.
	go func() {
		select {
		case <-subS.EndOfStoredEvents:
		case <-ctx.Done():
		}
	}()
	select {
	case <-subR.EndOfStoredEvents:
		res.listen = time.Since(start)
	case <-time.After(relayProbeListen):
		res.err = errors.New("no EOSE from the relay in 10s")
		return res
	case <-ctx.Done():
		res.err = ctx.Err()
		return res
	}

	for _, at := range times {
		if err := sleepUntil(ctx, start.Add(at)); err != nil {
			res.err = err
			return res
		}
		pr := relayProbe{at: at}
		// The library's own liveness check, in passing.
		ping := make(chan bool)
		go func() {
			pctx, cancel := context.WithTimeout(ctx, win)
			defer cancel()
			ping <- rR.Connection.Ping(pctx) == nil
		}()

		// The DM: an offer under a fresh attempt, wrapped as calltun
		// wraps it, published from the sender's connection.
		offer := sigMsg{Type: "offer", SDP: sdp, Attempt: newAttemptId()}
		wrap, err := wrapSignal(skS, pubR, offer, time.Now())
		if err != nil {
			<-ping
			res.err = err
			return res
		}
		by := time.Now().Add(win)
		pctx, cancel := context.WithDeadline(ctx, by)
		t0 := time.Now()
		err = rS.Publish(pctx, wrap)
		pr.pubOK, pr.pubTook = err == nil, time.Since(t0)
		cancel()
		if err != nil && strings.HasPrefix(err.Error(), "msg: ") {
			// The relay's own answer, as go-nostr marks it, not the
			// network's silence: it does not take these wraps at all — a
			// kind it keeps no events of, or a clock that is off. Nothing
			// further to measure on it.
			<-ping
			res.err = fmt.Errorf("refused the wrap at %s: %w", relayProbeLabel(at), err)
			return res
		}
		pr.offerOK, pr.offerTook = nextWrap(subR.Events, by, t0)
		if pr.offerOK {
			// The answer, published from the subscriber's own connection
			// — the acceptor's way — and looked for at the sender's.
			answer := sigMsg{Type: "answer", SDP: sdp, Attempt: offer.Attempt}
			if awrap, err := wrapSignal(skR, pubS, answer, time.Now()); err == nil {
				aby := time.Now().Add(win)
				apctx, acancel := context.WithDeadline(ctx, aby)
				t0 = time.Now()
				// Whether the relay took the answer shows in its delivery.
				_ = rR.Publish(apctx, awrap)
				acancel()
				pr.answerOK, pr.ansTook = nextWrap(subS.Events, aby, t0)
			}
		}
		pr.pingOK = <-ping
		res.probes = append(res.probes, pr)
	}
	return res
}

// nextWrap waits for the subscription's next event, but no later than
// deadline, dropping anything already waiting (a late arrival of an
// earlier exchange); ok says it came, and how long since `from`.
func nextWrap(events <-chan *nostr.Event, deadline, from time.Time) (ok bool, took time.Duration) {
	for {
		select {
		case <-events:
			continue
		default:
		}
		break
	}
	if remain := time.Until(deadline); remain > 0 {
		timer := time.NewTimer(remain)
		defer timer.Stop()
		select {
		case _, came := <-events:
			return came, time.Since(from)
		case <-timer.C:
		}
	}
	return false, 0
}

// sleepUntil waits for t, or for ctx.
func sleepUntil(ctx context.Context, t time.Time) error {
	if d := time.Until(t); d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// printRelayProbe prints one line per relay, best first, and then what
// to make of it: the relays that carried an exchange at each probe time,
// as a ready --relays value. A cell is "ok" when the DM and its answer
// both went through, "o" when only the DM arrived, "--" when nothing
// did; a trailing "*" marks an unanswered ping.
func printRelayProbe(w io.Writer, results []*relayResult, times []time.Duration, verbose bool) {
	const cell = 7
	width := len("relay")
	for _, r := range results {
		width = max(width, len(r.url))
	}
	head := fmt.Sprintf("%-*s  listen  ", width, "relay")
	for _, at := range times {
		head += fmt.Sprintf("%-*s", cell, "@"+relayProbeLabel(at))
	}
	fmt.Fprintln(w, head)
	for _, r := range results {
		name := fmt.Sprintf("%-*s", width, r.url)
		if r.err != nil {
			fmt.Fprintf(w, "%s  %s\n", name, r.err)
			continue
		}
		line := fmt.Sprintf("%s  %5s  ", name, r.listen.Round(time.Millisecond))
		for i := range r.probes {
			p := &r.probes[i]
			mark := "--"
			switch {
			case p.ok():
				mark = "ok"
			case p.offerOK:
				mark = "o"
			}
			if !p.pingOK {
				mark += "*"
			}
			line += fmt.Sprintf("%-*s", cell, mark)
		}
		fmt.Fprintln(w, strings.TrimRight(line, " ")+"  "+r.verdict())
		if verbose {
			for i := range r.probes {
				p := &r.probes[i]
				fmt.Fprintf(w, "      @%-6s taken=%s(%s) delivered=%s(%s) answered=%s(%s) ping=%s\n", relayProbeLabel(p.at),
					yes(p.pubOK), p.pubTook.Round(time.Millisecond), yes(p.offerOK), p.offerTook.Round(time.Millisecond),
					yes(p.answerOK), p.ansTook.Round(time.Millisecond), yes(p.pingOK))
			}
		}
	}

	fmt.Fprintln(w)
	for i := len(times) - 1; i >= 0; i-- {
		var urls []string
		for _, r := range results {
			if r.err == nil && r.probes[i].ok() {
				urls = append(urls, r.url)
			}
		}
		if len(urls) > 0 {
			fmt.Fprintf(w, "carried an exchange at %s (%d of %d): --relays %s\n",
				relayProbeLabel(times[i]), len(urls), len(results), strings.Join(urls, ","))
		}
	}
}

// relayProbeLabel is a probe time for the report: whole seconds bare,
// anything else with its unit — "20s", "600ms", "1.5s".
func relayProbeLabel(d time.Duration) string {
	switch {
	case d%time.Second == 0:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Second:
		return fmt.Sprintf("%dms", int(d/time.Millisecond))
	}
	return d.String()
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no "
}
