package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// nostr-keygen: the secret key goes to the file, hex on one line, 0600,
// where the daemon finds it; stdout is its public key, as an npub, and
// nothing else — the secret included.
func TestNostrKeygen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.key")
	code, out := runMain(t, "nostr-keygen", path)
	if code != 0 {
		t.Fatalf("code %d, output %q", code, out)
	}
	sk, err := loadNostrKey(path)
	if err != nil {
		t.Fatalf("the daemon cannot load what keygen wrote: %v", err)
	}
	pub, _ := nostr.GetPublicKey(sk)
	npub, _ := nip19.EncodePublicKey(pub)
	if out != npub+"\n" {
		t.Fatalf("stdout is %q, want the public key alone:\n%q", out, npub)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file: %v, %v; want mode 0600", info, err)
	}
}

// A file that is already there is left as it is — its key may be the one
// the peer is configured with — and nothing is printed in its place.
func TestNostrKeygenKeepsAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.key")
	if err := os.WriteFile(path, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runMain(t, "nostr-keygen", path)
	if code != 1 || out != "" {
		t.Fatalf("code %d, stdout %q; want a refusal and no output", code, out)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "mine\n" {
		t.Fatalf("the existing file was rewritten: %q, %v", b, err)
	}
}

// Nor is a dangling symlink under the name written through: the key lands
// in the file named, or nowhere.
func TestNostrKeygenDoesNotWriteThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	link := filepath.Join(dir, "a.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	code, out := runMain(t, "nostr-keygen", link)
	if code != 1 || out != "" {
		t.Fatalf("code %d, stdout %q; want a refusal and no output", code, out)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("the symlink's target was written: %v", err)
	}
}

// -h is help and an unknown flag is a usage error; neither is a file name.
// (keygen used to take its first argument for the file whatever it was: -h
// minted a key into a file called "-h".)
func TestNostrKeygenHelpIsNotAFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"help", []string{"-h"}, 0},
		{"help, long", []string{"--help"}, 0},
		{"unknown flag", []string{"--bogus"}, 2},
		{"no file", nil, 1},
		{"two files", []string{"a.key", "b.key"}, 1},
	} {
		var code int
		var out string
		captureStderr(t, func() { code, out = runMain(t, append([]string{"nostr-keygen"}, tc.args...)...) })
		if code != tc.want {
			t.Errorf("%s: code %d, want %d", tc.name, code, tc.want)
		}
		if tc.want == 0 && !strings.HasPrefix(out, "usage: calltun nostr-keygen FILE\n\n") {
			t.Errorf("%s: -h printed %q", tc.name, out)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		names := make([]string, len(left))
		for i, e := range left {
			names[i] = e.Name()
		}
		t.Fatalf("left behind in the working directory: %q", names)
	}
}

// What -h prints of a subcommand — its usage, then its flags, every line
// within usageWidth (with flag.PrintDefaults a description ran to 132
// columns) — is what the top-level usage says of it, row for row.
func TestHelpMatchesUsage(t *testing.T) {
	usageText := captureStderr(t, usage)
	for _, sub := range []string{"up", "accept", "offer", "stun-probe", "relay-probe", "nostr-keygen", "bench"} {
		helpMatchesUsage(t, usageText, sub)
	}
}

// helpMatchesUsage is TestHelpMatchesUsage for one subcommand; a
// subcommand the top-level usage does not list is only checked for width.
func helpMatchesUsage(t *testing.T, usageText, sub string) {
	t.Helper()
	code, out := runMain(t, sub, "-h")
	if code != 0 {
		t.Fatalf("calltun %s -h: code %d", sub, code)
	}
	for i, line := range strings.Split(out, "\n") {
		if n := columns(line); n > usageWidth {
			t.Errorf("calltun %s -h, line %d: %d columns: %q", sub, i+1, n, line)
		}
	}
	synopsis, _, _ := strings.Cut(out, "\n\n")
	var help []string
	for _, line := range strings.Split(synopsis, "\n") {
		help = append(help, strings.TrimSpace(strings.TrimPrefix(line, "usage: ")))
	}
	var rows []string
	for _, line := range strings.Split(usageText, "\n") {
		if row := strings.TrimSpace(line); strings.HasPrefix(row, "calltun "+sub+" ") {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return
	}
	if !slices.Equal(help, rows) {
		t.Errorf("calltun %s: -h says %q, the usage %q", sub, help, rows)
	}
}
