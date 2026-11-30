// Package cli is the calltun command line — a point-to-point link between
// two hosts over WebRTC, with IP packets (or Ethernet frames, in tap mode)
// carried inside the payload of real RTP packets, so the flow looks like a
// video call on the wire.
//
// Signaling is peer-to-peer over an SSH session (possibly routed via tor —
// that is just an ssh_config alias, calltun does not know about tor). There
// is no signaling server and no TURN: if UDP hole punching does not work,
// the link dies and the supervisor restarts it (crash-only).
//
// The tunnel device itself is created and configured externally (ifupdown,
// iproute2); calltun only attaches to an existing persistent device and
// never touches addresses, routes or MTU.
//
// Main is the process entry point, exported for multi-call binaries that
// embed calltun as an applet: it takes the arguments without argv[0], prints
// usage and errors itself and returns the exit status. It never calls
// os.Exit and never touches flag.CommandLine, so importing this package has
// no side effects.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	sockDirEnv = "CALLTUN_RUN_DIR"
	sockDirDef = "/run/calltun"
)

// Version is set by the build (-ldflags "-X ...cli.Version=...").
var Version = "dev"

// lg is the process logger. Main installs it before dispatching, and only
// once: what a subcommand's flags say after that is how verbose it logs
// (initLog sets the level), not which logger — pion callbacks of sessions
// past go on reading lg, and a re-assignment under them is a data race.
var lg *slog.Logger

// logLevel is the level lg logs at: a LevelVar, so that the level can be
// turned down or up in place, under those same readers.
var logLevel slog.LevelVar

// errHelp is what parseFlags returns for -h.
var errHelp = errors.New("help requested")

// usageError is a flag error: Main prints it with the usage and returns 2.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

// Main runs calltun with args (without argv[0]) and returns the exit status:
// 2 for a usage error, 1 for a failure, 0 otherwise.
func Main(args []string) int {
	initLog(false) // a subcommand may fail before it gets to set the level
	if len(args) == 0 {
		usage()
		return 2
	}

	// --dns is taken here, before any subcommand parses its own flags: it is
	// the one option every subcommand has, and the resolver has to be in
	// place before the first name is resolved.
	stripped, dnsFlag, fromFlag, err := takeDNS(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "calltun:", err)
		usage()
		return 2
	}
	args = stripped
	if len(args) == 0 {
		usage()
		return 2
	}
	if dnsFlag != "" {
		addrs, err := dnsAddrs(dnsFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "calltun:", err)
			usage()
			return 2
		}
		setResolver(addrs)
		source := dnsEnv
		if fromFlag {
			source = "--dns"
		}
		lg.Info("names are resolved through the given servers", "dns", strings.Join(addrs, ","), "from", source)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sub, rest := args[0], args[1:]
	switch sub {
	case "up":
		err = cmdUp(ctx, rest)
	case "accept":
		err = cmdAccept(ctx, rest)
	case "offer":
		err = cmdOffer(ctx, rest)
	case "exit":
		err = cmdExit(ctx, rest)
	case "stun-probe":
		err = cmdStunProbe(ctx, rest)
	case "relay-probe":
		err = cmdRelayProbe(ctx, rest)
	case "nostr-keygen":
		err = cmdNostrKeygen(ctx, rest)
	case "bench":
		err = cmdBench(ctx, rest)
	case "version", "-version", "--version":
		fmt.Fprintln(os.Stdout, "calltun", Version)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "calltun: unknown subcommand %q\n", sub)
		usage()
		return 2
	}
	var ue *usageError
	switch {
	case err == nil, errors.Is(err, errHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintln(os.Stderr, "calltun:", ue.err)
		usage()
		return 2
	default:
		lg.Error("exiting", "err", err)
		return 1
	}
}

const (
	// usageWidth is the column count the usage is laid out to fit. The text
	// of usage is wrapped by hand (TestUsageFitsWidth holds it to that), a
	// flag's description by printDefaults.
	usageWidth = 80

	// flagIndent is the column a flag's description starts at: where the tab
	// after "  -name type" lands.
	flagIndent = 8
)

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  calltun up --link NAME --ssh ALIAS [--offer-cmd calltun] [flags]
      initiator side
  calltun up --link NAME --nostr PEER --nostr-key FILE [flags]
      initiator side, nostr signaling
  calltun accept --link NAME [--nostr PEER --nostr-key FILE] [flags]
      responder daemon
  calltun offer --link NAME
      sshd-forced bridge
  calltun nostr-keygen FILE
      mint a nostr identity, print its public key
  calltun relay-probe [--relays LIST] [--at 1,10,20,30,60] [--window 4s]
      measure relays as calltun uses them
  calltun bench [--size 1360] [--in-flight 1,64] [--duration 2s]
      the data path against itself, over loopback
  calltun version

common flags:    --link NAME --dev NAME --mode tun|tap --stun LIST
                 --ice-timeout 30s -v
                 --forever (rerun the session in place on failure;
                 systemd-free experiments)
candidates:      --no-if A,B (never on these interfaces)
                 --if eth0 (only on these) --ip ADDR (only this address)
                 --no-ipv6 --host-only (no STUN)
                 --no-host (srflx only; needs STUN)
nostr signaling: --nostr (peer npub/hex; replaces --ssh),
                 --nostr-key (our secret),
                 --relays (comma list; default: curated public relays).
                 Signaling rides in ephemeral nostr gift wraps (kind 21059):
                 the shape of a DM, which the relay is not to keep.
resolver:        --dns SERVERS (any subcommand; env CALLTUN_DNS): resolve every
                 name through these servers — IP[:port], comma list — instead
                 of the system's; for hosts without /etc/resolv.conf
                 (Android/termux).
STUN list:       comma-separated host[:port] entries — candidates, not a set
                 to use at once: a probe picks the first live one per address
                 family for ICE (a single entry goes as is); "none" = host
                 candidates only. Default: the built-in collection.
`)
}

// parseFlags parses a subcommand's args with a FlagSet of its own: -h prints
// the subcommand's usage (newFlagSet) and returns errHelp, a bad flag
// returns a *usageError.
func parseFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// flag calls Usage itself on -h, into the discarded output; this
			// is the print.
			fs.SetOutput(os.Stdout)
			fs.Usage()
			return errHelp
		}
		return &usageError{err}
	}
	return nil
}

// printDefaults writes the flags of fs in the layout of flag.PrintDefaults
// -- "  -name type", the description under a tab -- except that a
// description is wrapped at usageWidth: PrintDefaults does not wrap, and
// the --stun one ran to 132 columns. A default is kept whole: on the last
// line of its description when it fits there, else on a line of its own.
func printDefaults(w io.Writer, fs *flag.FlagSet) {
	width := usageWidth - flagIndent
	fs.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		head := "  -" + f.Name
		if name != "" {
			head += " " + name
		}
		lines := wrapText(usage, width)
		// A default is printed unless it is the zero of its kind: "" for a
		// string flag, "false" for a bool, the only kinds calltun registers.
		if def := f.DefValue; def != "" && def != "false" {
			def = fmt.Sprintf("(default %q)", def)
			last := len(lines) - 1
			if utf8.RuneCountInString(lines[last])+1+utf8.RuneCountInString(def) <= width {
				lines[last] += " " + def
			} else {
				lines = append(lines, wrapText(def, width)...)
			}
		}
		// A one-letter flag keeps its description on the same line, as
		// PrintDefaults puts it.
		if len(head) > 4 {
			fmt.Fprintln(w, head)
		} else {
			fmt.Fprintln(w, head+"\t"+lines[0])
			lines = lines[1:]
		}
		for _, l := range lines {
			fmt.Fprintln(w, "    \t"+l)
		}
	})
}

// wrapText breaks s into lines of at most width columns, at spaces; a word
// too long for a line of its own is cut. A newline in s ends a line there.
func wrapText(s string, width int) []string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		var line []rune
		for _, field := range strings.Fields(para) {
			w := []rune(field)
			if len(line) > 0 && len(line)+1+len(w) > width {
				lines = append(lines, string(line))
				line = nil
			}
			for len(w) > width { // too long for a line of its own: cut
				lines = append(lines, string(w[:width]))
				w = w[width:]
			}
			if len(line) > 0 {
				line = append(line, ' ')
			}
			line = append(line, w...)
		}
		lines = append(lines, string(line))
	}
	return lines
}

// commonFlags holds the flags shared by up and accept. offer takes none of them.
type commonFlags struct {
	link    string
	dev     string
	mode    string
	stun    string
	iceWait string
	verbose bool
	forever bool
}

func registerCommon(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.link, "link", "", "link name: signaling socket identity and default device name (required)")
	fs.StringVar(&c.dev, "dev", "", "tun/tap device to attach to (default: --link)")
	fs.StringVar(&c.mode, "mode", "", "tun | tap (default: inferred from device name prefix)")
	// --stun is empty by default on purpose: the empty value is what lets
	// stunServers fall through to CALLTUN_STUN, then to the built-in
	// collection. A non-empty default here shadowed both — the daemons ran
	// on that one server and never saw the collection.
	fs.StringVar(&c.stun, "stun", "", `comma list of STUN servers to pick one from (default: built-in collection, or CALLTUN_STUN); "none" for host candidates only`)
	fs.StringVar(&c.iceWait, "ice-timeout", "30s", "how long to wait for ICE to connect after the exchange")
	fs.BoolVar(&c.verbose, "v", false, "debug logging")
	fs.BoolVar(&c.forever, "forever", false, "rerun the session in place on any failure (systemd Restart=always without systemd; for experiments)")
}

// initLog sets how verbose the process logs: debug with verbose or
// CALLTUN_VERBOSE, info otherwise. The logger itself is made here only if
// there is none yet (see lg).
func initLog(verbose bool) {
	lvl := slog.LevelInfo
	if verbose || os.Getenv("CALLTUN_VERBOSE") != "" {
		lvl = slog.LevelDebug
	}
	logLevel.Set(lvl)
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: &logLevel}))
	}
}

// resolveDevice maps --dev/--mode into a device name and TAP-or-not. The
// kernel does not care about name prefixes; the prefix is only a default
// for --mode, matching the persistent devices ifupdown creates.
func resolveDevice(c *commonFlags) (name string, tap bool, err error) {
	name = c.dev
	if name == "" {
		name = c.link
	}
	if name == "" {
		return "", false, fmt.Errorf("--link is required")
	}
	m := strings.ToLower(c.mode)
	if m == "" {
		switch {
		case strings.HasPrefix(name, "tun"):
			m = "tun"
		case strings.HasPrefix(name, "tap"):
			m = "tap"
		default:
			return "", false, fmt.Errorf("cannot infer --mode from device %q; pass --mode explicitly", name)
		}
	}
	if m != "tun" && m != "tap" {
		return "", false, fmt.Errorf("--mode must be tun or tap, got %q", c.mode)
	}
	return name, m == "tap", nil
}

// stunURLs normalizes the --stun flag into ICE server URLs.
func stunURLs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") || s == "-" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, ":") {
			p += ":3478"
		}
		if !strings.HasPrefix(p, "stun:") {
			p = "stun:" + p
		}
		out = append(out, p)
	}
	return out
}

func sockPath(link string) string {
	d := os.Getenv(sockDirEnv)
	if d == "" {
		d = sockDirDef
	}
	return filepath.Join(d, link+".sock")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
