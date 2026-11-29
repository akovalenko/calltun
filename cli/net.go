package cli

// Where pion's list of interfaces comes from. It enumerates them over
// netlink, which an unrooted Android app may not open: on a phone in termux
// the ICE agent could not be created at all ("failed to create network: route
// ip+net: netlinkrib: permission denied"). Where the list cannot be read, it
// is built from the routing table instead — the way left to a plain process:
// a connected UDP socket sends nothing, and its local address is the one the
// route to its far end picks.

import (
	"errors"
	"fmt"
	"net"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// stdNet is pion's stock transport.Net; tests replace it to deny netlink.
var stdNet = func() (transport.Net, error) { return stdnet.NewNet() }

// routeProbe is a place a route probe connects to; no packet ever goes there.
type routeProbe struct {
	network, address string
}

// routeProbes: one public address per family.
var routeProbes = []routeProbe{
	{"udp4", "1.1.1.1:53"},
	{"udp6", "[2606:4700:4700::1111]:53"},
}

// routeNet is the stock net with the interface list found by routing.
type routeNet struct {
	stdnet.Net
	interfaces []*transport.Interface
}

func (n *routeNet) Interfaces() ([]*transport.Interface, error) { return n.interfaces, nil }

func (n *routeNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	for _, ifc := range n.interfaces {
		if ifc.Index == index {
			return ifc, nil
		}
	}
	return nil, fmt.Errorf("%w: index=%d", transport.ErrInterfaceNotFound, index)
}

func (n *routeNet) InterfaceByName(name string) (*transport.Interface, error) {
	for _, ifc := range n.interfaces {
		if ifc.Name == name {
			return ifc, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", transport.ErrInterfaceNotFound, name)
}

// newRouteNet connects a UDP socket to each probe and keeps the address each
// one left by, as an interface of its own: route4, route6. A family no probe
// could connect in has no interface.
func newRouteNet(probes []routeProbe) (*routeNet, error) {
	n := &routeNet{}
	for _, p := range probes {
		raddr, err := net.ResolveUDPAddr(p.network, p.address)
		if err != nil {
			continue
		}
		conn, err := net.DialUDP(p.network, nil, raddr)
		if err != nil {
			continue
		}
		local, ok := conn.LocalAddr().(*net.UDPAddr)
		conn.Close()
		if !ok || local.IP == nil {
			continue
		}
		bits := 128
		if local.IP.To4() != nil {
			bits = 32
		}
		ifc := transport.NewInterface(net.Interface{
			Index: len(n.interfaces) + 1,
			Name:  "route" + p.network[len("udp"):],
			MTU:   1500,
			Flags: net.FlagUp,
		})
		ifc.AddAddress(&net.IPNet{IP: local.IP, Mask: net.CIDRMask(bits, bits)})
		n.interfaces = append(n.interfaces, ifc)
	}
	if len(n.interfaces) == 0 {
		return nil, errors.New("no address to gather on")
	}
	return n, nil
}

// transportNetFor returns the net a session gathers on: nil where pion's own
// will do, or the one built from routes where the interface list cannot be
// read.
func transportNetFor() (transport.Net, error) {
	_, err := stdNet()
	if err == nil {
		return nil, nil
	}
	r, rerr := newRouteNet(routeProbes)
	if rerr != nil {
		return nil, fmt.Errorf("the interfaces cannot be listed (%w) and the routes give none (%w)", err, rerr)
	}
	var addrs []string
	for _, ifc := range r.interfaces {
		ips, _ := ifc.Addrs()
		for _, a := range ips {
			addrs = append(addrs, a.String())
		}
	}
	lg.Warn("the interfaces cannot be listed here: gathering on what the routes pick", "err", err, "addresses", addrs)
	return r, nil
}
