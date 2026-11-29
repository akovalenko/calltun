package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v4"
)

// routeNet is the stock net for everything but the interface list.
var _ transport.Net = (*routeNet)(nil)

// addresses lists "name address" pairs the way pion sees them.
func addresses(n transport.Net) []string {
	ifaces, err := n.Interfaces()
	if err != nil {
		return []string{"ERR " + err.Error()}
	}
	var out []string
	for _, ifc := range ifaces {
		ips, _ := ifc.Addrs()
		for _, a := range ips {
			out = append(out, ifc.Name+" "+a.String())
		}
	}
	return out
}

// denyNetlink makes the stock net fail the way Android does; the tests point
// the route probes where they need them.
func denyNetlink(t *testing.T) {
	t.Helper()
	oldNet, oldProbes := stdNet, routeProbes
	stdNet = func() (transport.Net, error) {
		return nil, errors.New("route ip+net: netlinkrib: permission denied")
	}
	t.Cleanup(func() { stdNet, routeProbes = oldNet, oldProbes })
}

func loopbackProbes() []routeProbe {
	return []routeProbe{{"udp4", "127.0.0.1:53"}, {"udp6", "[::1]:53"}}
}

// Each probe leaves by the address its route picks; the interfaces are
// named after their family and are found by index and by name. A probe that
// cannot connect adds nothing; when none can, there is no net.
func TestRouteNet(t *testing.T) {
	n, err := newRouteNet(append(loopbackProbes(), routeProbe{"udp6", "not an address"}))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := addresses(n), []string{"route4 127.0.0.1/32", "route6 ::1/128"}; !slices.Equal(got, want) {
		t.Fatalf("interfaces = %q, want %q", got, want)
	}
	if ifc, err := n.InterfaceByName("route6"); err != nil || ifc.Index != 2 {
		t.Errorf("InterfaceByName(route6) = %v, %v", ifc, err)
	}
	if ifc, err := n.InterfaceByIndex(1); err != nil || ifc.Name != "route4" {
		t.Errorf("InterfaceByIndex(1) = %v, %v", ifc, err)
	}
	if _, err := n.InterfaceByName("wlan0"); !errors.Is(err, transport.ErrInterfaceNotFound) {
		t.Errorf("InterfaceByName(wlan0) = %v, want not found", err)
	}
	if _, err := newRouteNet([]routeProbe{{"udp4", "not an address"}}); err == nil || !strings.Contains(err.Error(), "no address to gather on") {
		t.Errorf("no probe connects: %v, want no net", err)
	}
}

// Where netlink is denied a session still gathers: the addresses come from
// the routes, and the candidate knobs apply to them as to any interface.
func TestSessionWithoutNetlink(t *testing.T) {
	testLog()
	denyNetlink(t)
	routeProbes = loopbackProbes()
	old := settingHook
	settingHook = func(se *webrtc.SettingEngine) {
		se.SetIncludeLoopbackCandidate(true)
		se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
		se.SetInterfaceFilter(func(name string) bool { return name == "route4" })
	}
	t.Cleanup(func() { settingHook = old })
	if got, want := gatherOffer(t, &gatherPolicy{}), []string{"host 127.0.0.1"}; !slices.Equal(got, want) {
		t.Fatalf("candidates without netlink = %q, want %q", got, want)
	}
}

// Where netlink answers, pion keeps to its own net.
func TestStockNetWhereNetlinkAnswers(t *testing.T) {
	testLog()
	tn, err := transportNetFor()
	if err != nil || tn != nil {
		t.Fatalf("transportNetFor = %v, %v; want nil, nil", tn, err)
	}
}

// Both ways closed: a session is refused at once, naming both reasons.
func TestNoNetAtAll(t *testing.T) {
	testLog()
	denyNetlink(t)
	routeProbes = []routeProbe{{"udp4", "not an address"}}
	_, err := newPeer(&gatherPolicy{})
	if err == nil || !strings.Contains(err.Error(), "netlinkrib") || !strings.Contains(err.Error(), "no address to gather on") {
		t.Fatalf("newPeer without netlink and without routes: %v, want an error naming both", err)
	}
}
