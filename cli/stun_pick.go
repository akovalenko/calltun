package cli

// STUN selection. Pion opens a socket of its own for every STUN server
// and keeps a srflx candidate from each one that answers
// (gatherCandidatesSrflx) — so a list handed to it as is costs a candidate
// per server, and one dead server holds the whole gathering until its STUN
// timeout. Here the list is what it should be, candidates: one Binding
// request to every server, in parallel, from a single socket per address
// family, and pion gets the first server that answered in each family —
// as an IP literal, so what was probed is what is used.
//
// The answers also say whether STUN is of any use here. A server that
// sees us at our own address means no NAT is in the way, and there a
// srflx candidate would only restate a host candidate: such a family is
// not handed to pion at all (unless --no-host asked for srflx only).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v4"
)

const (
	// stunPickTimeout is how long the servers have to answer: the probe's
	// whole cost when none does — what a session start pays on a host
	// whose route to every STUN server is dead. Name resolution gets the
	// same budget of its own.
	stunPickTimeout = 1500 * time.Millisecond

	// stunPickRetry is when every request goes out again: one lost packet
	// must not cost a server.
	stunPickRetry = 400 * time.Millisecond
)

// stunTarget is one listed server in one address family, resolved.
type stunTarget struct {
	family string // udp4 | udp6
	addr   *net.UDPAddr
	name   string // host:port as listed
}

func (t *stunTarget) url() string {
	return "stun:" + net.JoinHostPort(t.addr.IP.String(), strconv.Itoa(t.addr.Port))
}

// stunVerdict is what one family's probe found.
type stunVerdict struct {
	family string
	target *stunTarget // answered first; nil when none did
	mapped net.IP      // the address that server saw us at
	public bool        // ... and it is our own: no NAT in the way
	err    error       // ctx, or why the family could not be probed at all
}

// String is the verdict for logs.
func (v *stunVerdict) String() string {
	switch {
	case v.err != nil:
		return v.family + " not probed: " + v.err.Error()
	case v.target == nil:
		return v.family + " silent"
	case v.public:
		return v.family + " public (" + v.target.name + " sees us at " + v.mapped.String() + ")"
	default:
		return v.family + " nat (" + v.target.name + " sees us at " + v.mapped.String() + ")"
	}
}

// pickSTUN returns the policy to build pion with: pol, with its STUN list
// replaced by at most one server per address family — the one that
// answered the probe first. A list of one is an explicit choice and goes
// to pion untouched; an empty one is host-only; neither is probed.
//
// A family whose server sees us at our own address is left out: with
// host candidates being gathered, its srflx candidate would restate one.
func pickSTUN(ctx context.Context, pol *gatherPolicy) (*gatherPolicy, error) {
	if len(pol.stun) <= 1 {
		return pol, nil
	}
	started := time.Now()
	targets, err := resolveSTUN(ctx, pol.stun)
	if err != nil {
		return nil, err
	}

	families := stunFamilies(pol)
	verdicts := make([]stunVerdict, len(families))
	var wg sync.WaitGroup
	for i, family := range families {
		wg.Add(1)
		go func(i int, family string) {
			defer wg.Done()
			verdicts[i] = probeSTUN(ctx, pol, family, targets)
		}(i, family)
	}
	wg.Wait()
	// A session that ended during the probe is not a verdict of its own.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	q := *pol
	q.stun = nil
	notes := make([]string, 0, len(verdicts))
	for i := range verdicts {
		v := &verdicts[i]
		notes = append(notes, v.String())
		if v.target != nil && !(v.public && !pol.noHost) {
			q.stun = append(q.stun, v.target.url())
		}
	}
	if len(q.stun) == 0 && pol.noHost {
		return nil, fmt.Errorf("STUN: none of the %d servers answered within %s — and --no-host leaves nothing else to gather",
			len(pol.stun), stunPickTimeout)
	}
	used := "none"
	if len(q.stun) > 0 {
		used = strings.Join(q.stun, ",")
	}
	level := lg.Info
	if len(q.stun) == 0 && slices.ContainsFunc(verdicts, func(v stunVerdict) bool { return v.target == nil }) {
		// Servers were listed and no family got an answer: the link rests
		// on host candidates alone from here.
		level = lg.Warn
	}
	level("stun probe", "servers", len(pol.stun), "took", time.Since(started).Round(time.Millisecond),
		"use", used, "verdict", strings.Join(notes, "; "))
	return &q, nil
}

// stunFamilies are the address families srflx candidates can come from
// under pol — the ones pion opens srflx sockets for. A pinned address
// narrows them to its own family; --no-ipv6 drops the v6 one.
func stunFamilies(pol *gatherPolicy) []string {
	if pol.pinIP != nil && pol.pinIP.To4() == nil {
		return []string{"udp6"}
	}
	if pol.noIPv6 || pol.pinIP != nil {
		return []string{"udp4"}
	}
	return []string{"udp4", "udp6"}
}

// resolveSTUN turns the list into targets: every server, in every family
// it has an address in — one address per family, the first the resolver
// returns. Names are resolved all at once, under a deadline of their own:
// a dead resolver must not hold a session start either. A name that does
// not resolve is simply not a candidate.
func resolveSTUN(ctx context.Context, list []string) ([]stunTarget, error) {
	type entry struct {
		host string
		port int
	}
	var entries []entry
	for _, raw := range list {
		uri, err := stun.ParseURI(raw)
		if err != nil {
			continue
		}
		entries = append(entries, entry{host: uri.Host, port: uri.Port})
	}

	dctx, cancel := context.WithTimeout(ctx, stunPickTimeout)
	defer cancel()
	addrs := make([][]string, len(entries))
	var wg sync.WaitGroup
	for i, e := range entries {
		if net.ParseIP(e.host) != nil {
			addrs[i] = []string{e.host} // a literal needs no resolver
			continue
		}
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			addrs[i], _ = net.DefaultResolver.LookupHost(dctx, host)
		}(i, e.host)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var targets []stunTarget
	for i, e := range entries {
		var seen4, seen6 bool
		for _, a := range addrs[i] {
			ip := net.ParseIP(a)
			if ip == nil {
				continue
			}
			family, first := "udp6", !seen6
			if ip.To4() != nil {
				family, first = "udp4", !seen4
				seen4 = true
			} else {
				seen6 = true
			}
			if !first {
				continue // one address per family
			}
			targets = append(targets, stunTarget{
				family: family,
				addr:   &net.UDPAddr{IP: ip, Port: e.port},
				name:   net.JoinHostPort(e.host, strconv.Itoa(e.port)),
			})
		}
	}
	return targets, nil
}

// probeSTUN asks every target of one family, in parallel, from one socket
// bound like the ones pion will open (the pinned address, or any), and
// returns the first answer.
func probeSTUN(ctx context.Context, pol *gatherPolicy, family string, targets []stunTarget) stunVerdict {
	v := stunVerdict{family: family}
	targets = slices.DeleteFunc(slices.Clone(targets), func(t stunTarget) bool { return t.family != family })
	if len(targets) == 0 {
		v.err = errors.New("no server has an address in this family")
		return v
	}

	laddr := &net.UDPAddr{}
	if pol.pinIP != nil {
		laddr.IP = pol.pinIP
	}
	conn, err := net.ListenUDP(family, laddr)
	if err != nil {
		v.err = err
		return v
	}
	defer conn.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		// A cancelled session must not wait out the probe.
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()

	// One transaction per target: an answer is told by its transaction id.
	type request struct {
		target stunTarget
		tx     [stun.TransactionIDSize]byte
		wire   []byte
	}
	var requests []request
	for _, target := range targets {
		msg, err := stun.Build(stun.BindingRequest, stun.TransactionID)
		if err != nil {
			continue
		}
		requests = append(requests, request{target: target, tx: msg.TransactionID, wire: append([]byte(nil), msg.Raw...)})
	}
	send := func() error {
		for _, r := range requests {
			if _, err := conn.WriteToUDP(r.wire, r.target.addr); err != nil {
				return err
			}
		}
		return nil
	}
	if err := send(); err != nil {
		// No route of this family at all: said at once, not after the timeout.
		v.err = err
		return v
	}

	buf := make([]byte, 1500)
	deadline, next := time.Now().Add(stunPickTimeout), time.Now().Add(stunPickRetry)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			v.err = err
			return v
		}
		wait := deadline
		if next.Before(wait) {
			wait = next
		}
		_ = conn.SetReadDeadline(wait)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				v.err = ctx.Err()
				return v
			}
			// Only a read deadline is "nothing so far" — then the
			// requests go out once more, or the time is up.
			if !errors.Is(err, os.ErrDeadlineExceeded) || !time.Now().Before(deadline) {
				break
			}
			if err := send(); err != nil {
				v.err = err
				return v
			}
			next = time.Now().Add(stunPickRetry)
			continue
		}
		var msg stun.Message
		if msg.UnmarshalBinary(buf[:n]) != nil || msg.Type != stun.BindingSuccess {
			continue
		}
		i := slices.IndexFunc(requests, func(r request) bool { return r.tx == msg.TransactionID })
		if i < 0 {
			continue
		}
		var mapped stun.XORMappedAddress
		if mapped.GetFrom(&msg) != nil {
			continue
		}
		t := requests[i].target
		v.target = &t
		v.mapped = mapped.IP
		v.public = seesOwnAddress(family, pol, t.addr, mapped.IP)
		return v
	}
	return v
}

// seesOwnAddress reports whether the mapped address is this host's own —
// the address it sends to server from: the pinned one, or the one the
// route table picks. The latter is learned by connecting a throwaway
// socket to the server, which sends nothing.
func seesOwnAddress(family string, pol *gatherPolicy, server *net.UDPAddr, mapped net.IP) bool {
	if pol.pinIP != nil {
		return mapped.Equal(pol.pinIP)
	}
	d, err := net.DialUDP(family, nil, server)
	if err != nil {
		return false
	}
	defer d.Close()
	return mapped.Equal(d.LocalAddr().(*net.UDPAddr).IP)
}
