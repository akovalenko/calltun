package cli

// nostr.go — the nostr signaling transport: the same sigMsg line-JSON
// (offer/answer/ready/abort) carried inside NIP-59 gift wraps across a
// fan of public relays — the ephemeral ones, kind 21059. A calltun message
// is only good while its recipient is listening (the initiator asks again
// rather than lean on what a relay stored), which is what the kind says:
// the carriage of a nostr DM, for the relay not to keep. With kind 1059
// every ask of every session stayed on every relay for good. On the wire
// it is nostr DM traffic all the same; the inner rumor kind (21124,
// calltun signaling) is visible only to the configured peer — both sides
// know each other's key, which also authenticates the exchange (the seal
// inside a wrap is signed by the sender's real key and checked on unwrap).
//
// Relays never sync events with each other, so every message is published
// to ALL configured relays and read from whichever are alive; duplicates
// are dropped by rumor id.
//
// Nothing stale is acted upon. The kind does not see to that on its own:
// strfry, the software of every relay in the default list, keeps an
// ephemeral wrap five minutes by default, and a relay that knows nothing
// of the kind keeps it for good. So a relay may still hand a new
// subscriber stored events first, then EOSE, then whatever is published
// from then on; the stored part is a backlog, and offers in it were
// published before this side was listening — they are drained and
// ignored. That is the end of store-and-forward: a responder that was not
// up when an offer went out answers the initiator's next one, which is
// why the initiator asks again while unanswered (nostrAnswerWait). What
// is left is told apart by the attempt id: every offer carries a fresh
// one, and only messages echoing the current attempt are passed on.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/nbd-wtf/go-nostr/nip59"
)

const (
	// rumorKindSignal is the inner rumor kind. Anything in the application
	// range works — only the peer ever sees it; it is never published raw.
	rumorKindSignal = 21124

	// wrapKindEphemeral is NIP-59's ephemeral gift wrap: the structure of
	// kind 1059, for a message only the listeners are to get.
	wrapKindEphemeral = 21059

	// expiredReply is how strfry refuses an ephemeral event older than it
	// takes (events.rejectEphemeralEventsOlderThanSeconds, 60 by default).
	expiredReply = "ephemeral event expired"

	// publishStraggler: once one relay has accepted, wait at most this
	// long for the rest before moving on — a dead relay in the fan must
	// not add its connect timeout to every publish.
	publishStraggler = 2 * time.Second

	publishTimeout  = 15 * time.Second
	relayBackoffMax = 30 * time.Second
	relayLiveReset  = time.Minute // connected this long -> backoff resets

	// Gift-wrap size gates: the strictest observed public relay
	// (purplerelay.com) rejects encrypted content over 8192 bytes.
	wrapContentMax  = 8192
	wrapContentWarn = 6000
)

// nostrAnswerWait is how long an offer waits for its answer before the
// initiator sends it again under a fresh attempt id. A responder acts only
// on offers that arrive after it has started listening, so an offer that
// went out before then — or whose answer was lost — has to be asked again.
// An exchange normally takes a few seconds through the relays. A variable
// so the tests can shorten it.
var nostrAnswerWait = 10 * time.Second

// defaultNostrRelays — curated like the STUN list: free public relays
// that serve kind 1059 both ways without NIP-42 auth, verified live by
// an empirical probe (read EOSE + publish OK, throwaway keys) on
// 2026-11-24; relay.damus.io — down (503) that day. Candidates that
// also passed: nostr.mom, relay.noswhere.com. Override with --relays.
// All three run strfry, which took and delivered the ephemeral wrap too
// (2026-11-30).
const defaultNostrRelays = "wss://relay.primal.net,wss://nos.lol,wss://purplerelay.com"

// nostrFlags carries the nostr transport flags, shared by up and accept.
// --nostr (the peer's key) selects the nostr transport; xor with --ssh.
type nostrFlags struct {
	peer    string // peer identity: npub or 64-hex pubkey
	keyFile string // our secret key file: hex or nsec, one line
	relays  string // comma list of wss URLs
}

func (n *nostrFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&n.peer, "nostr", "", "nostr signaling: peer key (npub or hex); selects the nostr transport instead of ssh")
	fs.StringVar(&n.keyFile, "nostr-key", "", "nostr signaling: our secret key file (hex or nsec, 0600)")
	fs.StringVar(&n.relays, "relays", defaultNostrRelays, "nostr signaling: comma list of relay URLs")
}

// fanEvent is one unwrapped, authenticated, deduplicated rumor from any
// relay in the fan, with its (honest, non-backdated) created_at.
type fanEvent struct {
	msg sigMsg
	at  time.Time
}

// nostrFan is a signaling transport over a fan of nostr relays. It
// implements the same send/recvCtx surface as sigConn, so the exchange
// logic in signal.go runs unmodified over either transport.
//
// Correlation between the two async halves is by the sigMsg Attempt
// field: the fan adopts an attempt id when it delivers an
// offer (responder) or sends one (initiator), and from then on recv only
// passes messages echoing that attempt — the nostr analogue of "messages
// on the same ssh stream".
type nostrFan struct {
	sk, pub string // our identity
	peer    string // peer pubkey, hex
	relays  []string

	events chan fanEvent
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	attempt   string              // "" until adopted; then the only attempt recv passes
	attemptAt time.Time           // created_at of the adopted offer
	seen      map[string]struct{} // rumor ids already ingested

	// What each relay's reader is doing; send waits on it (awaitRelays).
	connsMu sync.Mutex
	conns   map[string]*nostr.Relay  // relays whose reader has a live connection
	states  map[string]readerState   // ... and what the rest are doing
	tried   map[string]uint64        // per relay: how many nudges had come when its reader last set out
	nudges  uint64                   // bumped by every nudge
	retry   chan struct{}            // closed by nudge: every reader waiting out a backoff retries
	kicks   map[string]chan struct{} // per relay: closed by redial, the reader drops its connection

	supersedeOnce sync.Once
	supersede     chan struct{} // closed when an offer NEWER than the adopted one arrives
}

func newNostrFan(sk, peer string, relays []string) (*nostrFan, error) {
	pub, err := nostr.GetPublicKey(sk)
	if err != nil {
		return nil, fmt.Errorf("nostr key: %w", err)
	}
	f := &nostrFan{
		sk: sk, pub: pub, peer: peer, relays: relays,
		events:    make(chan fanEvent, 64),
		seen:      make(map[string]struct{}),
		supersede: make(chan struct{}),
		retry:     make(chan struct{}),
	}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	for _, url := range relays {
		f.wg.Add(1)
		go f.reader(url)
	}
	return f, nil
}

// reader keeps one subscription per relay alive for the fan's lifetime,
// reconnecting with capped exponential backoff (reset after a connection
// has stayed up for relayLiveReset).
func (f *nostrFan) reader(url string) {
	defer f.wg.Done()
	backoff := 2 * time.Second
	for f.ctx.Err() == nil {
		// Each connection has its own context, a child of the fan's: a
		// redial closes the kick channel to end it on purpose.
		kick := f.armKick(url)
		ctx, cancel := context.WithCancel(f.ctx)
		go func() {
			select {
			case <-kick:
				cancel()
			case <-ctx.Done():
			}
		}()
		lived, err := f.readOnce(ctx, url, kick)
		cancel()
		if f.ctx.Err() != nil {
			return
		}
		if kicked(kick) {
			// Dropped for a redial, not lost: connect again at once.
			lg.Debug("nostr: relay connection dropped for a redial", "relay", url)
			continue
		}
		if lived >= relayLiveReset {
			backoff = 2 * time.Second
		}
		lg.Warn("nostr relay reader stopped, retrying", "relay", url, "err", err, "backoff", backoff)
		retry := f.enterWait(url)
		select {
		case <-time.After(backoff):
		case <-retry: // a message is waiting to go out: try again now
		case <-kick: // dropped for a redial before the backoff ran out
		case <-f.ctx.Done():
			return
		}
		if backoff < relayBackoffMax {
			backoff *= 2
			if backoff > relayBackoffMax {
				backoff = relayBackoffMax
			}
		}
	}
}

// readOnce serves one connection lifetime; returns how long the
// connection lasted and why it ended. The connection lives as long as
// ctx, the fan's own unless a redial (kick) cancels it — and then its
// websocket is closed, where the fan otherwise leaves its connections to
// the process.
func (f *nostrFan) readOnce(ctx context.Context, url string, kick <-chan struct{}) (lived time.Duration, err error) {
	start := time.Now()
	f.readerDialing(url)
	defer f.readerIdle(url)
	r, err := nostr.RelayConnect(ctx, url)
	if err != nil {
		return 0, fmt.Errorf("connect: %w", err)
	}
	defer func() {
		// The websocket, not the relay: go-nostr's Close races with its
		// own writer twice over, and an outside Close is what causes one
		// of the two — the library's reader then finds the error later
		// and writes it while the writer already reads it. Closing the
		// socket lets the reader find the error first and run the
		// library's close in order. The other race is in that close
		// itself (the writer nils r.Connection when the context goes, the
		// closer reads it after cancelling) and is there on any
		// disconnect, ours or the network's.
		if kicked(kick) && r.Connection != nil {
			_ = r.Connection.Close()
		}
	}()
	sub, err := r.Subscribe(ctx, nostr.Filters{wrapFilter(f.pub)})
	if err != nil {
		return time.Since(start), fmt.Errorf("subscribe: %w", err)
	}
	// From here the fan publishes over this connection too (send).
	f.readerIdle(url)
	f.setConn(url, r)
	defer f.setConn(url, nil)
	// The relay sends what it has stored, then EOSE, then what gets
	// published from now on. A relay that keeps ephemeral wraps — strfry
	// for five minutes, one that knows nothing of the kind for good —
	// gives every subscription a stored part, a reconnect's included; it
	// is the backlog, and offers in it are not acted upon (ingest). An
	// offer published while this reader was down arrives the moment the
	// initiator asks again.
	draining, ignored := true, 0
	eose := sub.EndOfStoredEvents
	for {
		select {
		case ev, ok := <-sub.Events:
			if !ok {
				return time.Since(start), subTrouble(sub, r)
			}
			lg.Debug("nostr: event from relay", "relay", url, "id", ev.ID)
			fe, drop, backlog := f.ingest(ev, draining)
			switch {
			case backlog:
				ignored++
			case !drop:
				select {
				case f.events <- fe:
				case <-ctx.Done():
					return time.Since(start), ctx.Err()
				}
			}
		case <-eose:
			// The stored part is over: from here on everything is live.
			// Logged unconditionally — this line is how one tells a relay
			// whose events actually arrive from one whose connection is
			// up but delivers nothing (the EOSE never comes).
			eose, draining = nil, false
			lg.Info("nostr: relay listening", "relay", url, "backlog_offers_ignored", ignored)
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		}
	}
}

// relayTrouble says why a relay's subscription ended, as go-nostr saw
// it. When the library closes a relay on its own — which only its ping
// watchdog does, after three pings in a row went unanswered (29s apart,
// 10s each: 97s after connecting) — its reader stops with a cancelled
// context or a closed socket and nothing more; any other error is what
// the network or the relay did.
func relayTrouble(r *nostr.Relay) string {
	// The reader sets it just before it unsubscribes us, but when the
	// watchdog closed the socket the two race: give it a moment to write
	// the error down.
	for i := 0; i < 30 && r.ConnectionError == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if err := r.ConnectionError; err != nil {
		msg := err.Error()
		if strings.Contains(msg, "context canceled") || strings.Contains(msg, "closed network connection") {
			return "closed by go-nostr's ping watchdog (three pings unanswered)"
		}
		return "read error: " + msg
	}
	return "no read error recorded"
}

// subTrouble says why a subscription ended before its context did. One the
// relay closed is quoted with its reason — strfry master answers a REQ for
// a kind it keeps behind NIP-42 AUTH with CLOSED "auth-required: …" — and
// without one it is whatever go-nostr saw (relayTrouble).
func subTrouble(sub *nostr.Subscription, r *nostr.Relay) error {
	select {
	case reason := <-sub.ClosedReason:
		err := fmt.Errorf("subscription closed by the relay: %s", reason)
		// Matched anywhere, not as a prefix: strfry wraps its reasons in
		// "ERROR: ".
		if strings.Contains(reason, "auth-required") {
			err = fmt.Errorf("%w — the relay keeps this kind behind NIP-42 AUTH, which calltun does not do", err)
		}
		return err
	default:
		return fmt.Errorf("subscription ended: %s", relayTrouble(r))
	}
}

// ingest unwraps a gift wrap and decides whether it enters the channel.
// Anything not decryptable by us, not from our peer, not our rumor kind,
// duplicated or unparsable is dropped (debug log) — the fan must never
// hand the exchange logic anything but a clean, peer-authenticated
// message. backlog says the event came out of the relay's stored part:
// an offer there was published before this side was listening, and is
// not to be acted upon.
func (f *nostrFan) ingest(ev *nostr.Event, backlog bool) (fe fanEvent, drop, fromBacklog bool) {
	decrypt := func(other, ciphertext string) (string, error) {
		ck, err := nip44.GenerateConversationKey(other, f.sk)
		if err != nil {
			return "", err
		}
		return nip44.Decrypt(ciphertext, ck)
	}
	rumor, err := nip59.GiftUnwrap(*ev, decrypt)
	if err != nil {
		lg.Debug("nostr: wrap not for us / bad", "err", err)
		return fe, true, false
	}
	if rumor.PubKey != f.peer {
		lg.Debug("nostr: rumor from non-peer key, dropped", "from", rumor.PubKey)
		return fe, true, false
	}
	if rumor.Kind != rumorKindSignal {
		lg.Debug("nostr: rumor kind is not signaling", "kind", rumor.Kind)
		return fe, true, false
	}
	var m sigMsg
	if err := json.Unmarshal([]byte(rumor.Content), &m); err != nil {
		lg.Debug("nostr: rumor content not a signaling message", "err", err)
		return fe, true, false
	}
	// Drained, and deliberately not remembered as seen: the same offer
	// coming in real time from another relay of the fan is a live one.
	if backlog && m.Type == "offer" {
		lg.Debug("nostr: offer from the relay backlog, not acted upon", "attempt", m.Attempt)
		return fe, true, true
	}
	f.mu.Lock()
	if _, dup := f.seen[rumor.ID]; dup {
		f.mu.Unlock()
		return fe, true, false
	}
	f.seen[rumor.ID] = struct{}{}
	f.mu.Unlock()
	fe = fanEvent{msg: m, at: rumor.CreatedAt.Time()}
	// Supersede detection lives here, not in recvEvent: during the ICE
	// wait nobody reads the channel, so a newer offer must raise the
	// signal from the reader path. An offer from the peer newer than the
	// one we adopted means the initiator has moved on — our session is a
	// zombie; the caller aborts, and the restarted daemon serves the
	// initiator's next one.
	f.mu.Lock()
	adopted, adoptedAt := f.attempt, f.attemptAt
	f.mu.Unlock()
	if adopted != "" && m.Type == "offer" && !fe.at.Before(adoptedAt) {
		f.markSuperseded()
		lg.Warn("nostr: newer offer arrived, session superseded", "attempt", m.Attempt)
	}
	return fe, false, false
}

// wrapSignal gift-wraps a signaling message addressed to the peer. The
// rumor carries an honest created_at, and the wrap the real one: a relay
// that knows the ephemeral kind takes an event only for a minute after
// its timestamp (strfry, measured live: 30s old taken, 61s old refused),
// where go-nostr would backdate the wrap by up to ten hours. Backdating
// is for a store read later, and an ephemeral wrap has none. The seal
// inside is still backdated. Split out of send for tests.
func wrapSignal(sk, peer string, m sigMsg, at time.Time) (nostr.Event, error) {
	content, err := json.Marshal(m)
	if err != nil {
		return nostr.Event{}, err
	}
	rumor := nostr.Event{
		Kind:      rumorKindSignal,
		Content:   string(content),
		CreatedAt: nostr.Timestamp(at.Unix()),
		Tags:      nostr.Tags{nostr.Tag{"p", peer}},
	}
	encrypt := func(plaintext string) (string, error) {
		ck, err := nip44.GenerateConversationKey(peer, sk)
		if err != nil {
			return "", err
		}
		return nip44.Encrypt(plaintext, ck)
	}
	sign := func(ev *nostr.Event) error { return ev.Sign(sk) }
	return nip59.GiftWrap(rumor, peer, encrypt, sign, func(w *nostr.Event) {
		w.Kind = wrapKindEphemeral
		w.CreatedAt = nostr.Now()
	})
}

// wrapFilter is what a listener asks a relay for: the wraps addressed to
// it, of the stored part one, the newest. Nothing stored is acted upon,
// and on a relay that keeps ephemeral wraps for good a key that has been
// asked at for hours has hundreds waiting — every (re)connection would
// download them all before it could hear anything live, and on a throttled
// link never get to the EOSE. `limit` bounds the stored query; what the
// relay passes on after the EOSE is not limited.
func wrapFilter(pub string) nostr.Filter {
	return nostr.Filter{
		Kinds: []int{wrapKindEphemeral},
		Tags:  nostr.TagMap{"p": []string{pub}},
		Limit: 1,
	}
}

// send wraps and publishes m to every relay; at least one must accept.
func (f *nostrFan) send(m sigMsg) error {
	wrap, err := wrapSignal(f.sk, f.peer, m, nostr.Now().Time())
	if err != nil {
		return fmt.Errorf("gift wrap: %w", err)
	}

	// Gift-wrap size gate, the MTU-gate philosophy at the signaling layer:
	// a host with many addresses gathers a candidate per address — host
	// ones, plus a srflx one per STUN server once a filter is in play —
	// the SDP bloats, and the strictest public relays reject oversized
	// encrypted content outright (purplerelay: 8192 bytes, observed live)
	// — while a multi-KB "DM" is also a fingerprint among ordinary ones.
	// Fail loudly with the fix (the candidate knobs) instead of
	// proceeding fragile; warn earlier.
	cands := strings.Count(m.SDP, "a=candidate:")
	if n := len(wrap.Content); n > wrapContentMax {
		return fmt.Errorf("gift wrap is %d bytes, over the relay limit %d (%s: %d ICE candidates) — cut the list: --ip ADDR, --host-only, --no-ipv6, --if",
			n, wrapContentMax, m.Type, cands)
	}
	if n := len(wrap.Content); n > wrapContentWarn {
		lg.Warn("nostr: large gift wrap", "bytes", n, "candidates", cands,
			"hint", "cut the candidate list to stay small: --ip ADDR, --host-only, --no-ipv6, --if")
	}
	lg.Debug("nostr: wrap built", "bytes", len(wrap.Content), "candidates", cands, "type", m.Type)

	if m.Type == "offer" {
		// A re-offer is a new exchange: the fan follows the LATEST attempt
		// it sent. Normally one offer per process (crash-only), but the
		// fan stays correct if reused across attempts.
		f.setAttempt(m.Attempt, nostr.Now().Time())
	}

	if len(f.relays) == 0 {
		return fmt.Errorf("nostr: no relays configured")
	}
	fanCtx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()
	// Published over the connections the readers already hold, one per
	// relay. A connection is not a thing to open per message: go-nostr
	// keeps it up until closed, and its Close races with its own writer
	// goroutine — so opened per message it either leaks (a websocket and
	// five goroutines each, for the rest of the process: measured) or
	// trips that race. The readers connect in the background, so the
	// first message is often ready before they are: wait for them.
	if err := f.awaitRelays(fanCtx); err != nil {
		return err
	}
	type res struct {
		url string
		err error
	}
	resCh := make(chan res, len(f.relays))
	for _, url := range f.relays {
		r := f.conn(url)
		if r == nil {
			// Still not up after the grace; the rest carry it.
			resCh <- res{url, errors.New("no connection in time (its reader is still connecting, or waiting to retry)")}
			continue
		}
		go func(url string, r *nostr.Relay) {
			if err := r.Publish(fanCtx, wrap); err != nil {
				resCh <- res{url, fmt.Errorf("publish: %w", err)}
				return
			}
			resCh <- res{url, nil}
		}(url, r)
	}
	var lastErr error
	accepted, done := 0, 0
	// Once one relay has accepted, wait at most publishStraggler for the
	// rest — a dead relay must not add its connect timeout to every
	// publish while the exchange is already provably delivered.
	straggler := time.NewTimer(time.Hour)
	if !straggler.Stop() {
		<-straggler.C
	}
	defer straggler.Stop()
	for done < len(f.relays) {
		select {
		case r := <-resCh:
			done++
			if r.err != nil {
				lg.Warn("nostr publish failed", "relay", r.url, "err", r.err)
				lastErr = r.err
			} else {
				if accepted == 0 {
					straggler.Reset(publishStraggler)
				}
				accepted++
			}
		case <-straggler.C:
			lg.Debug("nostr publish: moving on (first accept + grace)",
				"accepted", accepted, "of", len(f.relays))
			return nil
		}
	}
	if accepted == 0 {
		return refused(m.Type, lastErr)
	}
	lg.Debug("nostr published", "type", m.Type, "relays_ok", accepted, "of", len(f.relays))
	return nil
}

// refused is send's error when no relay took the message. A relay's
// "ephemeral event expired" gets its cause: the wrap is stamped as it is
// built, right before the publish, so that is a clock — this host's,
// behind, or the relay's, ahead.
func refused(mType string, lastErr error) error {
	err := fmt.Errorf("nostr: no relay accepted the %s: %v", mType, lastErr)
	if lastErr != nil && strings.Contains(lastErr.Error(), expiredReply) {
		hint := "a relay takes an ephemeral wrap for about a minute after its " +
			"timestamp: check this host's clock"
		err = fmt.Errorf("%w — %s", err, hint)
	}
	return err
}

// readerState is what a relay's reader is doing.
type readerState int

const (
	readerIdle    readerState = iota // connected, or not started
	readerDialing                    // establishing its connection right now
	readerWaiting                    // waiting out a retry backoff
)

// setConn notes — or, with nil, forgets — the reader's live connection
// to a relay; send publishes over these.
func (f *nostrFan) setConn(url string, r *nostr.Relay) {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if r == nil {
		delete(f.conns, url)
		return
	}
	if f.conns == nil {
		f.conns = make(map[string]*nostr.Relay)
	}
	f.conns[url] = r
}

func (f *nostrFan) conn(url string) *nostr.Relay {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	return f.conns[url]
}

// readerDialing marks the reader as setting out to connect: from here on
// it counts as having had its chance for every nudge so far.
func (f *nostrFan) readerDialing(url string) {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if f.states == nil {
		f.states = make(map[string]readerState)
		f.tried = make(map[string]uint64)
	}
	f.states[url] = readerDialing
	f.tried[url] = f.nudges
}

func (f *nostrFan) readerIdle(url string) {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	delete(f.states, url)
}

// enterWait marks the reader as waiting out a backoff and hands it the
// channel a nudge closes — in one step, so no nudge lands in between.
func (f *nostrFan) enterWait(url string) chan struct{} {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if f.states == nil {
		f.states = make(map[string]readerState)
		f.tried = make(map[string]uint64)
	}
	f.states[url] = readerWaiting
	if f.retry == nil {
		f.retry = make(chan struct{})
	}
	return f.retry
}

// fanState counts the relays with a live connection, and those without
// one whose reader owes a try: dialing, or waiting and not having set
// out since the last nudge.
func (f *nostrFan) fanState() (live, pending int) {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	live = len(f.conns)
	for url, st := range f.states {
		if _, up := f.conns[url]; up {
			continue
		}
		if st == readerDialing || f.tried[url] < f.nudges {
			pending++
		}
	}
	return live, pending
}

// nudge wakes every reader waiting out a retry backoff: there is a
// message to publish, and a relay of the fan should get its chance now
// rather than when the backoff runs out.
func (f *nostrFan) nudge() {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if f.retry != nil {
		close(f.retry)
	}
	f.retry = make(chan struct{})
	f.nudges++
}

// awaitRelays waits for the fan's connections before a message goes out:
// first for one relay — there is nothing to publish over until then —
// then for the rest for the straggler grace, those still establishing a
// connection and those just woken up to. A relay that stays down must
// not hold the message back: after the grace, or once its woken reader
// has tried and failed, the live relays carry it. (Waiting for the first
// relay alone was not enough either: at a daemon's start the readers are
// a second or two apart, and the first offer went to one relay of three.)
func (f *nostrFan) awaitRelays(ctx context.Context) error {
	f.nudge()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if live, _ := f.fanState(); live > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("nostr: no relay connected: %w", ctx.Err())
		case <-tick.C:
		}
	}
	grace := time.NewTimer(publishStraggler)
	defer grace.Stop()
	for {
		live, pending := f.fanState()
		if live >= len(f.relays) || pending == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil // the publishes report it
		case <-grace.C:
			return nil
		case <-tick.C:
		}
	}
}

// kicked says whether a redial closed the reader's kick channel.
func kicked(kick <-chan struct{}) bool {
	select {
	case <-kick:
		return true
	default:
		return false
	}
}

// armKick gives a reader a fresh redial channel for its next connection.
func (f *nostrFan) armKick(url string) chan struct{} {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if f.kicks == nil {
		f.kicks = make(map[string]chan struct{})
	}
	kick := make(chan struct{})
	f.kicks[url] = kick
	return kick
}

// redial drops every connection the fan holds, to be made again at once,
// so that the next message goes out over connections younger than
// itself. It is for an initiator asking again: on a network that lets a
// session to a relay live for a matter of seconds (one ISP did, for
// every relay tried), an ask over the connections of ten seconds ago is
// a publish that only times out.
func (f *nostrFan) redial() {
	f.connsMu.Lock()
	f.conns = nil // no stale connection is picked for publishing from here on
	for url, kick := range f.kicks {
		if kick != nil {
			close(kick)
			f.kicks[url] = nil
		}
	}
	f.nudges++ // every reader owes a try again: send waits for the new connections
	f.connsMu.Unlock()
}

// answerWait makes the fan a transport the initiator asks again on: an
// offer of ours that is still unanswered after this long goes out again
// under a fresh attempt id (signal.go).
func (f *nostrFan) answerWait() time.Duration { return nostrAnswerWait }

// recvCtx hands the exchange the next relevant message, honoring ctx.
func (f *nostrFan) recvCtx(ctx context.Context) (sigMsg, error) {
	fe, err := f.recvEvent(ctx)
	if err != nil {
		return sigMsg{}, err
	}
	return fe.msg, nil
}

// recvEvent implements the fan's correlation policy on the merged event
// channel:
//   - with no attempt adopted (responder side), the next live offer is
//     delivered — at once; among several already queued the newest, since
//     an initiator that asked again has moved on from the others;
//   - afterwards, only messages echoing the adopted attempt pass (the
//     initiator's answer/abort, the responder's ready); an offer NEWER
//     than the adopted one raises the supersede signal instead — the
//     initiator has moved on, the current session is a zombie.
func (f *nostrFan) recvEvent(ctx context.Context) (fanEvent, error) {
	if f.currentAttempt() != "" {
		adoptedAt := f.attemptTime()
		for {
			select {
			case fe := <-f.events:
				if fe.msg.Attempt == f.currentAttempt() {
					return fe, nil
				}
				if fe.msg.Type == "offer" && !fe.at.Before(adoptedAt) {
					f.markSuperseded()
					lg.Warn("nostr: newer offer arrived, session superseded", "attempt", fe.msg.Attempt)
					return fanEvent{}, fmt.Errorf("superseded by newer offer")
				}
				lg.Debug("nostr: message for another attempt, dropped", "type", fe.msg.Type)
			case <-ctx.Done():
				return fanEvent{}, ctx.Err()
			case <-f.ctx.Done():
				return fanEvent{}, fmt.Errorf("nostr fan shut down")
			}
		}
	}
	// Responder awaiting an offer. A live one goes to the exchange at
	// once; if more are already queued behind it, the newest of them goes
	// instead — an initiator that has asked again has moved on from the
	// others, and answering those burns an exchange each.
	var first *fanEvent
	for {
		if best := f.newestQueuedOffer(first); best != nil {
			f.adoptOffer(best)
			return *best, nil
		}
		select {
		case fe := <-f.events:
			if fe.msg.Type != "offer" {
				lg.Debug("nostr: non-offer before any offer, dropped", "type", fe.msg.Type)
				continue
			}
			first = &fe
		case <-ctx.Done():
			return fanEvent{}, ctx.Err()
		case <-f.ctx.Done():
			return fanEvent{}, fmt.Errorf("nostr fan shut down")
		}
	}
}

// newestQueuedOffer takes every offer already waiting on the channel,
// besides the one given, and returns the newest; nil when there is none.
// Non-offers waiting there are dropped. Newest by publication time, with
// arrival order breaking ties — nostr timestamps are second-granular, and
// a later arrival is the later publication.
func (f *nostrFan) newestQueuedOffer(first *fanEvent) *fanEvent {
	best := first
	for {
		var fe fanEvent
		select {
		case fe = <-f.events:
		default:
			return best
		}
		if fe.msg.Type != "offer" {
			lg.Debug("nostr: non-offer before any offer, dropped", "type", fe.msg.Type)
			continue
		}
		if best == nil || !fe.at.Before(best.at) {
			best = &fe
		}
	}
}

func (f *nostrFan) currentAttempt() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempt
}

func (f *nostrFan) attemptTime() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attemptAt
}

// adoptOffer adopts the offer's attempt as the current exchange.
func (f *nostrFan) adoptOffer(best *fanEvent) {
	f.mu.Lock()
	f.attempt = best.msg.Attempt
	f.attemptAt = best.at
	f.mu.Unlock()
}

// markSuperseded latches the supersede signal (idempotent).
func (f *nostrFan) markSuperseded() {
	f.supersedeOnce.Do(func() { close(f.supersede) })
}

// Superseded fires when an offer newer than the adopted one arrives —
// the caller should abort the session promptly: answering the zombie
// burns a full ICE wait for nothing, the restart answers the fresh one.
func (f *nostrFan) Superseded() <-chan struct{} { return f.supersede }

func (f *nostrFan) adopt(attempt string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempt == "" && attempt != "" {
		f.attempt = attempt
	}
}

// setAttempt overwrites the correlation attempt (a re-offer supersedes),
// stamping the new exchange's offer time for supersede comparison.
func (f *nostrFan) setAttempt(attempt string, at time.Time) {
	if attempt == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempt = attempt
	f.attemptAt = at
}

func (f *nostrFan) Close() error {
	f.cancel()
	f.wg.Wait()
	return nil
}

// --- keys, flags, wiring helpers ---

// parseNostrIdentity maps npub/nsec bech32 or plain hex to hex.
func parseNostrIdentity(s string) (string, error) {
	s = strings.TrimSpace(s)
	if prefix, data, err := nip19.Decode(s); err == nil {
		switch prefix {
		case "npub", "nsec":
			switch v := data.(type) {
			case string:
				return v, nil
			case []byte:
				return hex.EncodeToString(v), nil
			}
		}
		return "", fmt.Errorf("unexpected bech32 prefix %q", prefix)
	}
	if len(s) == 64 && isHex(s) {
		return s, nil
	}
	return "", fmt.Errorf("not an npub/nsec/hex key")
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// loadNostrKey reads our secret key: hex or nsec, one line, 0600 advised.
func loadNostrKey(path string) (sk string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sk, err = parseNostrIdentity(strings.TrimSpace(string(b)))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if pub, err := nostr.GetPublicKey(sk); err != nil || pub == "" {
		return "", fmt.Errorf("%s: not a valid secret key", path)
	}
	return sk, nil
}

// newAttemptId mints a random signaling attempt id.
func newAttemptId() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand failure is unrecoverable here
	}
	return hex.EncodeToString(b[:])
}

// nostrTransport validates the flags and builds the fan.
func nostrTransport(nf *nostrFlags) (*nostrFan, error) {
	if nf.peer == "" {
		return nil, fmt.Errorf("--nostr (peer key) is required for the nostr transport")
	}
	if nf.keyFile == "" {
		return nil, fmt.Errorf("--nostr-key is required with --nostr")
	}
	peer, err := parseNostrIdentity(nf.peer)
	if err != nil {
		return nil, fmt.Errorf("--nostr: %w", err)
	}
	sk, err := loadNostrKey(nf.keyFile)
	if err != nil {
		return nil, err
	}
	relays := splitList(nf.relays)
	if len(relays) == 0 {
		relays = splitList(defaultNostrRelays)
	}
	fan, err := newNostrFan(sk, peer, relays)
	if err != nil {
		return nil, err
	}
	pub, _ := nostr.GetPublicKey(sk)
	lg.Info("nostr signaling fan up", "pub", pub, "peer", peer, "relays", len(relays))
	return fan, nil
}

// cmdNostrKeygen mints a nostr identity for a link endpoint: the secret
// key goes to FILE (hex, one line, 0600), and the public key is printed, as
// an npub — the value for the peer's --nostr, and the only thing on stdout.
func cmdNostrKeygen(ctx context.Context, args []string) error {
	fs := newFlagSet("nostr-keygen", `FILE

Mint a nostr identity for a link endpoint: the secret key goes to FILE
(hex, one line, 0600; FILE must not exist yet), and the public key is
printed, as an npub — the value for the other side's --nostr, and the
only thing on stdout.`)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || fs.Arg(0) == "" {
		return fmt.Errorf("usage: calltun nostr-keygen FILE")
	}
	sk := nostr.GeneratePrivateKey()
	pub, err := nostr.GetPublicKey(sk)
	if err != nil {
		return err
	}
	npub, err := nip19.EncodePublicKey(pub)
	if err != nil {
		return err
	}
	if err := writeKeyFile(fs.Arg(0), sk); err != nil {
		return err
	}
	fmt.Println(npub)
	return nil
}

// writeKeyFile writes the secret key to a file of its own — and to no
// other: one that is already there is left as it is (its key may be the
// one the peer is configured with), and a dangling symlink under the name
// is not written through.
func writeKeyFile(path, sk string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString(sk + "\n"); err != nil {
		f.Close()
		os.Remove(path) // not half a key file
		return err
	}
	return f.Close()
}
