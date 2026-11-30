package cli

// ICE candidate knobs, shared by up, accept and exit. Every address a
// host carries is paid for in candidates: pion gathers a host candidate
// per address, and a srflx candidate per (address, STUN server) as soon
// as any filter is in play. Each is a line in the SDP — which over nostr
// has to fit the strictest relay's gift-wrap limit — and a probe for the
// peer to run. --if/--no-if cut by interface; the rest cut finer:
// --no-ipv6 by address family, --ip down to one address, --host-only /
// --no-host by candidate type. They are all filters on one enumeration,
// so they compose: --if eth0 --ip A keeps A, provided eth0 carries it.

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

// gatherFlags holds the flags that steer candidate gathering.
type gatherFlags struct {
	fs *flag.FlagSet

	noIf, pinIf, ip string
	hostOnly        bool
	noIPv6, noHost  bool
}

func (g *gatherFlags) register(fs *flag.FlagSet) {
	g.fs = fs
	fs.StringVar(&g.noIf, "no-if", "", "comma list of interfaces to never gather ICE candidates on (up/accept: the served device by default)")
	fs.StringVar(&g.pinIf, "if", "", "pin ICE candidates to these interfaces ONLY (overrides --no-if)")
	fs.StringVar(&g.ip, "ip", "", "pin ICE candidates to this local address ONLY, host and srflx alike")
	fs.BoolVar(&g.hostOnly, "host-only", false, "gather host candidates only, no STUN (a public address needs nothing else; same as --stun none)")
	fs.BoolVar(&g.noIPv6, "no-ipv6", false, "gather no IPv6 candidates and pair with none of the peer's")
	fs.BoolVar(&g.noHost, "no-host", false, "gather no host candidates, srflx only (needs STUN)")
}

// policy resolves the flags into what newPeer gathers, refusing what
// contradicts itself or can never gather anything. A flag wins over its
// env fallback — the form unit-driven daemons have, via the unit's
// EnvironmentFile: CALLTUN_IP for --ip, and a set CALLTUN_HOST_ONLY /
// CALLTUN_NO_IPV6 / CALLTUN_NO_HOST for the switches (the CALLTUN_VERBOSE
// convention: any non-empty value means on).
//
// dev is the served device, "" for exit: it is always excluded, and a pin
// that names it is refused — media sent there would loop into our own
// reader.
func (g *gatherFlags) policy(c *commonFlags, dev string) (*gatherPolicy, error) {
	p := &gatherPolicy{
		stun:       stunServers(c.stun),
		excludeIfs: excludedIfaces(g.noIf, dev),
		pinIfs:     pinnedIfaces(g.pinIf, dev),
	}
	if containsStr(p.pinIfs, dev) {
		return nil, fmt.Errorf("--if must not include the served device %s (media would loop into its own reader)", dev)
	}
	if ip := flagOrEnv(g.ip, "CALLTUN_IP"); ip != "" {
		if p.pinIP = net.ParseIP(ip); p.pinIP == nil {
			return nil, fmt.Errorf("--ip %q: not an IP address", ip)
		}
	}
	p.noIPv6 = g.noIPv6 || os.Getenv("CALLTUN_NO_IPV6") != ""
	p.noHost = g.noHost || os.Getenv("CALLTUN_NO_HOST") != ""

	if p.noIPv6 && p.pinIP != nil && p.pinIP.To4() == nil {
		return nil, fmt.Errorf("--no-ipv6 leaves nothing to gather from --ip %s, an IPv6 address", p.pinIP)
	}

	// --host-only is --stun none under the name of its intent. A STUN
	// list asked for next to it is a contradiction, not something to
	// drop quietly.
	if g.hostOnly || os.Getenv("CALLTUN_HOST_ONLY") != "" {
		wantsStun := (g.given("stun") && len(stunURLs(c.stun)) > 0) || len(stunURLs(os.Getenv("CALLTUN_STUN"))) > 0
		switch {
		case wantsStun:
			return nil, fmt.Errorf("--host-only contradicts the STUN list asked for (--stun, CALLTUN_STUN): keep one")
		case p.noHost:
			return nil, fmt.Errorf("--host-only with --no-host leaves no kind of candidate to gather")
		}
		p.stun = nil
	} else if p.noHost && len(p.stun) == 0 {
		return nil, fmt.Errorf("--no-host needs STUN: without a STUN server there would be no candidates at all")
	}
	return p, nil
}

// given reports whether the flag was passed on this command line.
func (g *gatherFlags) given(name string) bool {
	seen := false
	if g.fs != nil {
		g.fs.Visit(func(f *flag.Flag) {
			if f.Name == name {
				seen = true
			}
		})
	}
	return seen
}

// flagOrEnv is the flag value, or its env fallback when the flag is unset.
func flagOrEnv(flagVal, env string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv(env)
}

// String names the policy the way its flags do, for logs and errors —
// as it takes effect: an interface pin supersedes the exclusion list.
func (p *gatherPolicy) String() string {
	var parts []string
	if p.loopback {
		parts = append(parts, "loopback")
	}
	if len(p.pinIfs) > 0 {
		parts = append(parts, "if="+strings.Join(p.pinIfs, ","))
	} else if len(p.excludeIfs) > 0 {
		parts = append(parts, "no-if="+strings.Join(p.excludeIfs, ","))
	}
	if p.pinIP != nil {
		parts = append(parts, "ip="+p.pinIP.String())
	}
	if p.noIPv6 {
		parts = append(parts, "no-ipv6")
	}
	switch {
	case len(p.stun) == 0:
		parts = append(parts, "host-only")
	case p.noHost:
		parts = append(parts, "no-host")
	}
	return strings.Join(parts, " ")
}
