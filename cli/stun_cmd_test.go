package cli

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// stunAttribute is one STUN attribute, a TLV padded to four bytes.
func stunAttribute(typ uint16, val []byte) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(len(val)))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// The mapped address is read in the attribute's own family. Over IPv6 it is
// sixteen bytes: read as an IPv4 one, a phone showed up as "42.0.31.160" —
// the first four bytes of its IPv6 address.
func TestParseSTUNResponse(t *testing.T) {
	cookie := []byte{0x21, 0x12, 0xa4, 0x42}
	txid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	mask := append(append([]byte{}, cookie...), txid...) // cookie, then the transaction id
	const port = 47438
	v4 := net.IPv4(91, 78, 42, 17).To4()
	v6 := net.ParseIP("2a00:1fa0:4720:9b90:784c:be7d:abc1:f3f2").To16()

	mapped := func(family byte, ip net.IP, xor bool) []byte {
		v := make([]byte, 4, 20)
		v[1] = family
		p := port
		if xor {
			p ^= 0x2112
		}
		binary.BigEndian.PutUint16(v[2:4], uint16(p))
		for i, b := range ip {
			if xor {
				b ^= mask[i]
			}
			v = append(v, b)
		}
		return v
	}
	header := make([]byte, 20)
	// SOFTWARE with lengths 7 and 5: one padded with three bytes, one with one.
	ahead := append(stunAttribute(0x8022, []byte("natlab1")), stunAttribute(0x8022, []byte("natla"))...)
	const xor, plain = 0x0020, 0x0001

	for _, tc := range []struct {
		name     string
		attr     []byte
		wantIP   net.IP
		wantPort int
		wantErr  string
	}{
		{"IPv4, XOR, behind attributes of odd length", stunAttribute(xor, mapped(1, v4, true)), v4, port, ""},
		{"IPv6, XOR", stunAttribute(xor, mapped(2, v6, true)), v6, port, ""},
		{"IPv6, plain", stunAttribute(plain, mapped(2, v6, false)), v6, port, ""},
		{"IPv4, plain", stunAttribute(plain, mapped(1, v4, false)), v4, port, ""},
		{"no mapped address", ahead, nil, 0, "no mapped address"},
		{"unknown family", stunAttribute(xor, mapped(0, v4, true)), nil, 0, "unknown address family"},
	} {
		ip, gotPort, err := parseSTUNResponse(append(append([]byte{}, header...), append(append([]byte{}, ahead...), tc.attr...)...), mask)
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: error = %v, want %q", tc.name, err, tc.wantErr)
			}
		case err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case !ip.Equal(tc.wantIP) || gotPort != tc.wantPort:
			t.Errorf("%s = %s:%d, want %s:%d", tc.name, ip, gotPort, tc.wantIP, tc.wantPort)
		}
	}
}
