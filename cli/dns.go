package cli

// --dns: the name servers this process resolves through, instead of the
// system's. The Go resolver reads /etc/resolv.conf; on Android (termux) there
// is none, so every name fails unless something binds one into place. The
// flag is taken in Main ahead of the subcommands' own parsing, so it reaches
// every subcommand that resolves a name — STUN hosts, relay URLs, ssh
// destinations, the dials of an exit. CALLTUN_DNS is the fallback for daemons
// under units.
//
// A list is used in turn, within one exchange: the question goes to the
// first server and, while nothing comes back, to each of the others. That
// cannot be done per dial — a UDP dial to a dead server succeeds, and the
// resolver gives up on the socket only when its read runs out of time, and
// it asks A and AAAA at once — so the connection returned to the resolver
// does it itself (dnsUDP).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	dnsEnv = "CALLTUN_DNS"

	// dnsStep is how long one server has a question to itself before the
	// next is asked as well; dnsLag is how long a server that was asked
	// first and lost to another goes last.
	dnsStep = 300 * time.Millisecond
	dnsLag  = 30 * time.Second
)

// takeDNS takes "--dns SERVERS" out of args — both spellings, "--dns X" and
// "--dns=X" — and returns what is left, the servers to use and whether they
// came from the flag (else from CALLTUN_DNS, else none). Only args ahead of a
// bare "--" are looked at: everything after it goes to ssh verbatim.
func takeDNS(args []string) (rest []string, servers string, fromFlag bool, err error) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		var val string
		var isDNS bool
		switch {
		case a == "-dns" || a == "--dns":
			if i+1 >= len(args) {
				return nil, "", false, fmt.Errorf("flag needs an argument: %s", a)
			}
			i++
			val, isDNS = args[i], true
		case strings.HasPrefix(a, "-dns="), strings.HasPrefix(a, "--dns="):
			val, isDNS = a[strings.IndexByte(a, '=')+1:], true
		}
		if !isDNS {
			rest = append(rest, a)
			continue
		}
		if fromFlag {
			return nil, "", false, errors.New("--dns given twice")
		}
		if strings.TrimSpace(val) == "" {
			return nil, "", false, errors.New("--dns: no servers given")
		}
		servers, fromFlag = val, true
	}
	if servers == "" {
		servers = strings.TrimSpace(os.Getenv(dnsEnv))
	}
	return rest, servers, fromFlag, nil
}

// dnsAddrs normalizes a server list into dial addresses: an IP literal with
// an optional port (53 without one), as many as given. A name is refused:
// the resolver is the thing being replaced and cannot resolve its own server.
func dnsAddrs(servers string) ([]string, error) {
	var out []string
	for _, s := range splitList(servers) {
		var host, port string
		if h, p, err := net.SplitHostPort(s); err == nil {
			host, port = h, p
		} else {
			host, port = s, "53"
		}
		if port == "" {
			port = "53"
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf("--dns: %s is not an IP address", s)
		}
		if _, err := net.LookupPort("udp", port); err != nil {
			return nil, fmt.Errorf("--dns: %s", err)
		}
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	if len(out) == 0 {
		return nil, errors.New("--dns: no servers given")
	}
	return out, nil
}

// family names the socket family that reaches ip.
func family(ip net.IP) string {
	if ip.To4() != nil {
		return "udp4"
	}
	return "udp6"
}

// dnsPool is the server list with a memory. The server that answered the
// last exchange is asked first; servers that were asked before it and lost
// to another go last for a while, so a dead first server costs one step once,
// not a step on every name.
type dnsPool struct {
	mu      sync.Mutex
	servers []*net.UDPAddr
	lead    int
	lag     []time.Time // per server: not before this may it be asked first
}

func (p *dnsPool) leadAddr() *net.UDPAddr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.servers[p.lead]
}

// order lists the servers of one address family: the lead, then the rest,
// then the ones going last. The callers hold p.mu.
func (p *dnsPool) order(fam string) []int {
	var first, rest, last []int
	now := time.Now()
	for i, s := range p.servers {
		if family(s.IP) != fam {
			continue
		}
		switch {
		case i == p.lead:
			first = append(first, i)
		case now.Before(p.lag[i]):
			last = append(last, i)
		default:
			rest = append(rest, i)
		}
	}
	return append(append(first, rest...), last...)
}

// answered notes that server i answered an exchange whose question had
// reached the servers in asked: those ahead of i lost the race.
func (p *dnsPool) answered(asked []int, i int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, j := range asked {
		if j == i {
			break
		}
		p.lag[j] = time.Now().Add(dnsLag)
	}
	p.lead = i
}

func (p *dnsPool) indexOf(from net.Addr) int {
	ua, ok := from.(*net.UDPAddr)
	if !ok {
		return -1
	}
	for i, s := range p.servers { // fixed once built
		if s.Port == ua.Port && s.IP.Equal(ua.IP) {
			return i
		}
	}
	return -1
}

// dnsUDP is one resolver exchange over UDP: an unconnected socket the
// question leaves to the servers in turn, and the first answer to arrive is
// the one read, whichever server sent it.
type dnsUDP struct {
	*net.UDPConn
	pool  *dnsPool
	asked []int // servers the question has reached, in order
	done  chan struct{}
	once  sync.Once
}

// Write sends the question to the first server and arms the rest: each is
// asked in turn while no answer has come.
func (c *dnsUDP) Write(b []byte) (int, error) {
	c.pool.mu.Lock()
	order := c.pool.order(family(c.LocalAddr().(*net.UDPAddr).IP))
	c.asked = []int{order[0]}
	c.pool.mu.Unlock()
	if _, err := c.UDPConn.WriteTo(b, c.pool.servers[order[0]]); err != nil {
		return 0, err
	}
	go func() {
		for _, i := range order[1:] {
			select {
			case <-time.After(dnsStep):
			case <-c.done:
				return
			}
			if _, err := c.UDPConn.WriteTo(b, c.pool.servers[i]); err != nil {
				return
			}
			c.pool.mu.Lock()
			c.asked = append(c.asked, i)
			c.pool.mu.Unlock()
		}
	}()
	return len(b), nil
}

// Read returns the first answer to arrive and tells the pool who sent it.
func (c *dnsUDP) Read(b []byte) (int, error) {
	n, from, err := c.UDPConn.ReadFrom(b)
	if err != nil {
		return n, err
	}
	if i := c.pool.indexOf(from); i >= 0 {
		c.pool.mu.Lock()
		asked := append([]int(nil), c.asked...)
		c.pool.mu.Unlock()
		c.pool.answered(asked, i)
	}
	return n, nil
}

func (c *dnsUDP) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.UDPConn.Close()
}

// setResolver points the process-wide resolver at addrs. The Go resolver is
// forced (PreferGo) — the cgo path would go around Dial. An exchange opens
// in the address family of the lead server; the others are reached once one
// of theirs answers.
func setResolver(addrs []string) {
	p := &dnsPool{lag: make([]time.Time, len(addrs))}
	for _, a := range addrs {
		udp, err := net.ResolveUDPAddr("udp", a) // a literal and a port: nothing to resolve
		if err != nil {
			continue
		}
		p.servers = append(p.servers, udp)
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			lead := p.leadAddr()
			if !strings.HasPrefix(network, "udp") { // a truncated answer is asked again over TCP
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, lead.String())
				if err != nil {
					return nil, fmt.Errorf("--dns: %s: %w", lead, err)
				}
				return conn, nil
			}
			conn, err := net.ListenUDP(family(lead.IP), nil)
			if err != nil {
				return nil, fmt.Errorf("--dns: %w", err)
			}
			return &dnsUDP{UDPConn: conn, pool: p, done: make(chan struct{})}, nil
		},
	}
}
