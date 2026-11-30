package cli

// calltun stun-probe: measure the built-in STUN collection (plus any
// extra --stun servers) from THIS host — the tool for "which hosts work
// under which conditions" evaluations.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// parseSTUNResponse walks the STUN attribute TLVs for XOR-MAPPED-ADDRESS
// (0x0020) or MAPPED-ADDRESS (0x0001). mask is the request's magic cookie
// followed by its transaction ID.
func parseSTUNResponse(msg, mask []byte) (net.IP, int, error) {
	if len(msg) < 20 {
		return nil, 0, fmt.Errorf("short response")
	}
	off := 20
	for off+4 <= len(msg) {
		attr := binary.BigEndian.Uint16(msg[off : off+2])
		l := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		if off+4+l > len(msg) {
			break
		}
		v := msg[off+4 : off+4+l]
		if attr == 0x0020 || attr == 0x0001 {
			return parseMappedAddr(v, mask, attr == 0x0020)
		}
		off += 4 + l + (4-l%4)%4 // attributes are padded to 4 bytes
	}
	return nil, 0, fmt.Errorf("no mapped address attribute")
}

// parseMappedAddr decodes one mapped-address attribute. The family is the
// attribute's own: over IPv6 the address is 16 bytes, and reading its first
// four as an IPv4 address reported a phone as "42.0.31.160" — the first four
// bytes of its IPv6 address. An XOR attribute is unmasked with the cookie
// alone for IPv4 and with cookie and transaction ID for IPv6.
func parseMappedAddr(v, mask []byte, xor bool) (net.IP, int, error) {
	if len(v) < 4 {
		return nil, 0, fmt.Errorf("short mapped address")
	}
	var raw []byte
	switch v[1] {
	case 0x01:
		if len(v) < 8 {
			return nil, 0, fmt.Errorf("short IPv4 mapped address")
		}
		raw = append([]byte(nil), v[4:8]...)
	case 0x02:
		if len(v) < 20 {
			return nil, 0, fmt.Errorf("short IPv6 mapped address")
		}
		raw = append([]byte(nil), v[4:20]...)
	default:
		return nil, 0, fmt.Errorf("unknown address family %d", v[1])
	}
	if xor {
		if len(mask) < len(raw) {
			return nil, 0, fmt.Errorf("no transaction id to unmask a %d-byte address", len(raw))
		}
		for i := range raw {
			raw[i] ^= mask[i]
		}
		return net.IP(raw), int(binary.BigEndian.Uint16(v[2:4])) ^ 0x2112, nil
	}
	return net.IP(raw), int(binary.BigEndian.Uint16(v[2:4])), nil
}

func cmdStunProbe(ctx context.Context, args []string) error {
	fs := newFlagSet("stun-probe", "[--stun LIST]")
	var c commonFlags
	registerCommon(fs, &c) // brings --stun; extra servers go there
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	initLog(false)

	servers := defaultSTUNServers
	if e := splitList(c.stun); len(e) > 0 && !strings.EqualFold(c.stun, "none") {
		servers = append(servers, splitList(normalizeStun(c.stun))...)
	}

	type result struct {
		server string
		ok     bool
		lat    time.Duration
		mapped string
		err    string
	}
	results := make(chan result, len(servers))
	for _, srv := range servers {
		go func(srv string) {
			r := result{server: srv}
			conn, err := net.DialTimeout("udp", srv, 3*time.Second)
			if err != nil {
				r.err = err.Error()
				results <- r
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			var txid [12]byte
			rand.Read(txid[:])
			req := make([]byte, 20)
			binary.BigEndian.PutUint16(req[0:2], 0x0001)
			binary.BigEndian.PutUint16(req[2:4], 0)
			binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
			copy(req[8:20], txid[:])
			t0 := time.Now()
			if _, err := conn.Write(req); err != nil {
				r.err = err.Error()
				results <- r
				return
			}
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err != nil {
				r.err = err.Error()
				results <- r
				return
			}
			r.lat = time.Since(t0)
			ip, port, perr := parseSTUNResponse(buf[:n], req[4:20])
			if perr != nil {
				r.err = perr.Error()
			} else {
				r.ok = true
				r.mapped = net.JoinHostPort(ip.String(), strconv.Itoa(port))
			}
			results <- r
		}(srv)
	}

	var all []result
	for range servers {
		select {
		case r := <-results:
			all = append(all, r)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].ok != all[j].ok {
			return all[i].ok
		}
		return all[i].lat < all[j].lat
	})
	okCount := 0
	for _, r := range all {
		if r.ok {
			okCount++
			fmt.Printf("OK   %-32s %5dms  %s\n", r.server, r.lat.Milliseconds(), r.mapped)
		} else {
			fmt.Printf("FAIL %-32s %s\n", r.server, r.err)
		}
	}
	fmt.Printf("%d/%d reachable\n", okCount, len(all))
	if okCount == 0 {
		return errors.New("no STUN server reachable")
	}

	// Phase 2: ONE socket against several servers — the mapping
	// comparison that classifies the NAT (the parallel probes above each
	// use their own socket, so their ports are never comparable).
	var reachable []string
	for _, r := range all {
		if r.ok && len(reachable) < 4 {
			reachable = append(reachable, r.server)
		}
	}
	fmt.Println("--- same-socket pass (NAT classification):")
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return err
	}
	defer conn.Close()
	seen := map[string]bool{}
	for _, srv := range reachable {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		var txid [12]byte
		rand.Read(txid[:])
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:2], 0x0001)
		binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
		copy(req[8:20], txid[:])
		raddr, err := net.ResolveUDPAddr("udp", srv)
		if err != nil {
			continue
		}
		if _, err := conn.WriteTo(req, raddr); err != nil {
			continue
		}
		buf := make([]byte, 1024)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			fmt.Printf("     %-32s no response\n", srv)
			continue
		}
		ip, port, perr := parseSTUNResponse(buf[:n], req[4:20])
		if perr != nil {
			fmt.Printf("     %-32s %s\n", srv, perr)
			continue
		}
		m := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		seen[m] = true
		fmt.Printf("     %-32s %s\n", srv, m)
	}
	switch len(seen) {
	case 0:
		fmt.Println("NAT: no classification (no same-socket responses)")
	case 1:
		fmt.Println("NAT: mapping consistent across destinations -> endpoint-independent (cone; punches with anyone incl. symmetric peers via prflx)")
	default:
		fmt.Println("NAT: mapping varies per destination -> endpoint-dependent (symmetric; still punches vs a CONE peer via prflx; only symmetric x symmetric fails)")
	}
	return nil
}
