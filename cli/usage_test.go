package cli

import (
	"bytes"
	"flag"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// captureStderr runs fn with os.Stderr captured and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = saved }()
	fn()
	w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// The usage is laid out by hand and grew a line at a time — to 109
// columns. Every line fits usageWidth.
func TestUsageFitsWidth(t *testing.T) {
	for _, line := range strings.Split(captureStderr(t, usage), "\n") {
		if n := utf8.RuneCountInString(line); n > usageWidth {
			t.Errorf("usage line of %d columns: %s", n, line)
		}
	}
}

// -h of every subcommand: no line past usageWidth. With flag.PrintDefaults
// the --stun description ran to 132 columns. (exit parses its flags only in
// the userspace build; in the other it prints nothing here.)
func TestDefaultsFitWidth(t *testing.T) {
	for _, sub := range []string{"up", "accept", "offer", "exit", "stun-probe", "relay-probe"} {
		_, out := runMain(t, sub, "-h")
		for i, line := range strings.Split(out, "\n") {
			if n := columns(line); n > usageWidth {
				t.Errorf("calltun %s -h, line %d: %d columns: %q", sub, i+1, n, line)
			}
		}
	}
}

// What fits a line is what flag.PrintDefaults prints.
func TestPrintDefaultsMatchesStdlib(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("dev", "", "tun/tap device to attach to (default: --link)")
	fs.String("mode", "tun", "tun | tap")
	fs.Bool("forever", false, "rerun the session in place on any failure")
	fs.Bool("v", false, "debug logging")
	var ours, std bytes.Buffer
	printDefaults(&ours, fs)
	fs.SetOutput(&std)
	fs.PrintDefaults()
	if ours.String() != std.String() {
		t.Errorf("printDefaults:\n%s\nflag.PrintDefaults:\n%s", ours.String(), std.String())
	}
}

// A description that does not fit is wrapped. A default is kept whole: on
// the last line that has room for it, else on a line of its own.
func TestPrintDefaultsWraps(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("ice-timeout", "30s", "how long to wait for ICE to connect after the exchange")
	fs.String("offer-cmd", "calltun", "remote calltun binary (path or command) for the offer bridge")
	fs.String("relays", "wss://relay.primal.net,wss://nos.lol,wss://purplerelay.com", "nostr signaling: comma list of relay URLs")
	fs.String("stun", "", `comma list of STUN servers to pick one from (default: built-in collection, or CALLTUN_STUN); "none" for host candidates only`)
	fs.Bool("forever", false, "rerun the session in place on any failure (systemd Restart=always without systemd; for experiments)")
	var buf bytes.Buffer
	printDefaults(&buf, fs)
	want := []string{
		"  -forever",
		"    \trerun the session in place on any failure (systemd Restart=always",
		"    \twithout systemd; for experiments)",
		"  -ice-timeout string",
		"    \thow long to wait for ICE to connect after the exchange (default \"30s\")",
		"  -offer-cmd string",
		"    \tremote calltun binary (path or command) for the offer bridge",
		"    \t(default \"calltun\")",
		"  -relays string",
		"    \tnostr signaling: comma list of relay URLs",
		"    \t(default \"wss://relay.primal.net,wss://nos.lol,wss://purplerelay.com\")",
		"  -stun string",
		"    \tcomma list of STUN servers to pick one from (default: built-in",
		"    \tcollection, or CALLTUN_STUN); \"none\" for host candidates only",
	}
	if got := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n"); !slices.Equal(got, want) {
		t.Errorf("printDefaults:\n%s\nwant:\n%s", buf.String(), strings.Join(want, "\n"))
	}
}

func TestWrapText(t *testing.T) {
	for _, tc := range []struct {
		name, s string
		width   int
		want    []string
	}{
		{"fits as is", "a b c", 10, []string{"a b c"}},
		{"breaks at spaces", "aaa bbb ccc", 7, []string{"aaa bbb", "ccc"}},
		{"a word too long for a line of its own is cut", "abcdefghij k", 4, []string{"abcd", "efgh", "ij k"}},
		{"a character is never cut in two", "———x", 2, []string{"——", "—x"}},
		{"a newline ends a line there", "a b\n\n c", 10, []string{"a b", "", "c"}},
		{"nothing", "", 10, []string{""}},
	} {
		if got := wrapText(tc.s, tc.width); !slices.Equal(got, tc.want) {
			t.Errorf("%s: wrapText(%q, %d) = %q, want %q", tc.name, tc.s, tc.width, got, tc.want)
		}
	}
}

// columns is how wide a line is on a terminal: a tab ends at the next
// multiple of 8.
func columns(line string) int {
	n := 0
	for _, r := range line {
		if r == '\t' {
			n += 8 - n%8
		} else {
			n++
		}
	}
	return n
}
