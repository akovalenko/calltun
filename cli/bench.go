package cli

// calltun bench: the data path against itself. Both ends of a link live in
// this one process, the media path is loopback and the tunnel device is
// memory: no root, no TUN device, nothing leaves the host. What comes out
// is how many frames a second this machine moves through calltun and what
// each one costs in CPU -- the number that compares one box with another,
// and the one a projection to a router is carried from.
//
// The ends run what up and accept run, the exchange included; only the
// device is a stand-in. Left out is what a router adds on top: the
// device's own reads and writes, the NIC driver, the kernel's slow path.
// CPU per frame is the two ends together, where a router pays one of them
// for a frame.
//
// The sender never runs free: it may have at most N frames the receiver
// has not given back yet (--in-flight N). A sender faster than the
// receiver would otherwise flood it, and on a single CPU it starves it
// outright. One frame in flight is a link the network limits -- every
// frame waits for the one before it; more is the sender working the
// receiver as hard as it goes.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	benchDefaultSize     = "1360"
	benchDefaultInFlight = "1,64"
	benchDefaultDuration = "2s"
)

// A row: the link comes up, frames flow until the path is warm, then the
// measurement proper. The receiving end's reader exists only once the
// sender's first packet reaches it, which waits on the peer's keepalive --
// a second or so; the link is given far longer.
const (
	benchLinkWait  = 20 * time.Second
	benchWarm      = 256 // frames that must arrive before a row is measured
	benchSettle    = 100 * time.Millisecond
	benchDrainWait = time.Second // for the sender to stop and its frames to arrive
)

// benchSource is the sending end's tunnel device: every Read returns one
// more frame, for as long as there is a credit to take -- one per frame the
// receiver gave back. stop ends it for good; Close unblocks a waiting Read.
type benchSource struct {
	frame    []byte
	credits  <-chan struct{}
	done     chan struct{}
	once     sync.Once // closes done, one time
	stopping atomic.Bool
	sent     atomic.Int64
}

func newBenchSource(size int, credits <-chan struct{}) *benchSource {
	return &benchSource{frame: make([]byte, size), credits: credits, done: make(chan struct{})}
}

func (s *benchSource) Read(p []byte) (int, error) {
	if s.stopping.Load() {
		return 0, io.EOF
	}
	select {
	case <-s.credits:
	case <-s.done:
		return 0, io.ErrClosedPipe
	}
	// The row may have ended while the credit was waited for: a frame sent
	// now would be one nobody counts.
	if s.stopping.Load() {
		return 0, io.EOF
	}
	copy(p, s.frame)
	s.sent.Add(1)
	return len(s.frame), nil
}

func (s *benchSource) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

func (s *benchSource) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *benchSource) stop() { s.stopping.Store(true) }

// benchSink is the receiving end's tunnel device: it counts the frames
// written to it and gives each one's credit back. Its Read never returns --
// this end sends nothing.
type benchSink struct {
	size    int
	credits chan<- struct{}
	done    chan struct{}
	once    sync.Once // closes done, one time
	arrived atomic.Int64
	short   atomic.Int64 // frames that did not come whole
}

func newBenchSink(size int, credits chan<- struct{}) *benchSink {
	return &benchSink{size: size, credits: credits, done: make(chan struct{})}
}

func (s *benchSink) Read(p []byte) (int, error) {
	<-s.done
	return 0, io.ErrClosedPipe
}

func (s *benchSink) Write(p []byte) (int, error) {
	if len(p) != s.size {
		s.short.Add(1)
	}
	s.arrived.Add(1)
	select {
	case s.credits <- struct{}{}:
	default: // the sender is gone: no credit is left to be taken
	}
	return len(p), nil
}

func (s *benchSink) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

// benchTransport is one end of an in-memory signaling channel: what send
// leaves lands in the other end's inbox. Buffered, so the two ends never
// wait on each other -- the ready/ready handshake writes both ways at once.
type benchTransport struct {
	inbox, outbox chan sigMsg
}

func (t *benchTransport) send(m sigMsg) error {
	t.outbox <- m
	return nil
}

func (t *benchTransport) recvCtx(ctx context.Context) (sigMsg, error) {
	select {
	case m := <-t.inbox:
		return m, nil
	case <-ctx.Done():
		return sigMsg{}, ctx.Err()
	}
}

func (t *benchTransport) Close() error { return nil }

// benchLink brings up a link the way up and accept do -- the daemons' own
// session functions -- with both ends here and the candidates on loopback.
// The initiator sends, the responder receives; on success the peers are the
// caller's to release.
func benchLink(ctx context.Context) (a, b *peer, err error) {
	pol := &gatherPolicy{loopback: true}
	toInitiator, toResponder := make(chan sigMsg, 16), make(chan sigMsg, 16)
	initiator := &benchTransport{inbox: toInitiator, outbox: toResponder}
	responder := &benchTransport{inbox: toResponder, outbox: toInitiator}

	sctx, cancel := context.WithTimeout(ctx, benchLinkWait)
	defer cancel()
	answered := make(chan error, 1)
	go func() {
		off, err := recvOffer(sctx, responder)
		if err == nil {
			b, err = answerOffer(sctx, responder, off, pol)
		}
		answered <- err
	}()
	a, err = initiatorSession(sctx, &commonFlags{iceWait: "15s"}, initiator, nil, pol)
	if err != nil {
		return nil, nil, fmt.Errorf("initiator: %w", err)
	}
	if err := <-answered; err != nil {
		a.release()
		return nil, nil, fmt.Errorf("responder: %w", err)
	}
	return a, b, nil
}

// linkEnded is a tunnel's return before its time: runTunnel only returns
// nil on its context, which is not cancelled here.
func linkEnded(when string, err error) error {
	if err == nil {
		return fmt.Errorf("the link ended %s", when)
	}
	return fmt.Errorf("the link ended %s: %w", when, err)
}

type benchResult struct {
	inFlight int
	frames   int64         // sent during the row, all of them arrived
	seconds  float64       // until the last of them did
	cpu      time.Duration // the process's, meanwhile
	lost     int64         // sent in this row and never arrived
	short    int64
}

func (r benchResult) fps() float64      { return float64(r.frames) / r.seconds }
func (r benchResult) cores() float64    { return r.cpu.Seconds() / r.seconds }
func (r benchResult) perFrame() float64 { return r.cpu.Seconds() * 1e6 / float64(r.frames) }

// benchRow measures the data path at one in-flight value, on a link of its
// own: fresh peers, so nothing of the row before is left in any buffer.
func benchRow(ctx context.Context, size, inFlight int, d time.Duration) (benchResult, error) {
	var r benchResult
	r.inFlight = inFlight
	a, b, err := benchLink(ctx)
	if err != nil {
		return r, err
	}
	defer a.release()
	defer b.release()

	credits := make(chan struct{}, inFlight)
	for range inFlight {
		credits <- struct{}{}
	}
	src := newBenchSource(size, credits)
	dst := newBenchSink(size, credits)
	defer src.Close()
	defer dst.Close()

	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	senderDone, receiverDone := make(chan error, 1), make(chan error, 1)
	go func() { senderDone <- runTunnel(lctx, a, src) }()
	go func() { receiverDone <- runTunnel(lctx, b, dst) }()

	// Warm-up, and the proof that the path carries frames at all.
	deadline := time.Now().Add(benchLinkWait)
	for dst.arrived.Load() < benchWarm {
		select {
		case err := <-senderDone:
			return r, linkEnded("before it warmed up", err)
		case err := <-receiverDone:
			return r, linkEnded("before it warmed up", err)
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(5 * time.Millisecond):
			if time.Now().After(deadline) {
				return r, fmt.Errorf("%d frames did not arrive in %s (in flight %d)", benchWarm, benchLinkWait, inFlight)
			}
		}
	}
	time.Sleep(benchSettle)

	// The row ends when its last frame is delivered, not at the whistle:
	// the frames in flight at the whistle were sent inside the row, and
	// are paid for inside it too.
	cpu0, t0, sent0, arrived0 := cpuTime(), time.Now(), src.sent.Load(), dst.arrived.Load()
	select {
	case err := <-senderDone:
		return r, linkEnded("mid-row", err)
	case err := <-receiverDone:
		return r, linkEnded("mid-row", err)
	case <-ctx.Done():
		return r, ctx.Err()
	case <-time.After(d):
	}
	whistle := time.Now()
	src.stop()
	select {
	case <-senderDone: // stopped for good: its count is final
	case err := <-receiverDone:
		return r, linkEnded("mid-row", err)
	case <-time.After(benchDrainWait):
	}
	sent1 := src.sent.Load()
	for dst.arrived.Load() < sent1 && time.Since(whistle) < benchDrainWait {
		time.Sleep(500 * time.Microsecond)
	}
	arrived1 := dst.arrived.Load()
	cpu1, t1 := cpuTime(), time.Now()

	r.seconds, r.cpu, r.short = t1.Sub(t0).Seconds(), cpu1-cpu0, dst.short.Load()
	if arrived1 >= sent1 {
		r.frames = sent1 - sent0
	} else {
		// A frame that never arrived keeps the count short: the wait above
		// ran out instead of ending. What did arrive is counted; the row
		// says so.
		r.lost = sent1 - arrived1
		r.frames = sent1 - sent0
		if arrived := arrived1 - arrived0; arrived < r.frames {
			r.frames = arrived
		}
	}
	if r.frames == 0 {
		return r, fmt.Errorf("no frame arrived in %s (in flight %d)", d, inFlight)
	}
	return r, nil
}

// cpuTime is the CPU time this process has used, user and system together.
func cpuTime() time.Duration {
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	tv := func(t unix.Timeval) time.Duration {
		return time.Duration(t.Sec)*time.Second + time.Duration(t.Usec)*time.Microsecond
	}
	return tv(ru.Utime) + tv(ru.Stime)
}

// benchLogLevel is how loud the bench is: debug when asked for (-v, or
// CALLTUN_VERBOSE), warn otherwise -- the rows are the output, and what
// the two ends log on their way is not.
func benchLogLevel(verbose bool) slog.Level {
	if verbose || os.Getenv("CALLTUN_VERBOSE") != "" {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

func cmdBench(ctx context.Context, args []string) error {
	fs := newFlagSet("bench", "[--size 1360] [--in-flight 1,64] [--duration 2s]")
	var size, inFlight, duration string
	var verbose bool
	fs.StringVar(&size, "size", benchDefaultSize, fmt.Sprintf("frame size in bytes, 2 to %d", maxFrame))
	fs.StringVar(&inFlight, "in-flight", benchDefaultInFlight, "comma list of the frames the sender may have outstanding, a row per value: 1 is a link the network limits, more is the sender working the receiver as hard as it goes")
	fs.StringVar(&duration, "duration", benchDefaultDuration, "how long each row is measured")
	fs.BoolVar(&verbose, "v", false, "debug logging, a line per frame: the rows then measure the logger too")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	logLevel.Set(benchLogLevel(verbose))

	n, err := strconv.Atoi(size)
	if err != nil || n < 2 || n > maxFrame {
		return fmt.Errorf("--size %q: want a frame size in bytes, 2 to %d", size, maxFrame)
	}
	var flights []int
	for _, v := range splitList(inFlight) {
		f, err := strconv.Atoi(v)
		if err != nil || f < 1 {
			return fmt.Errorf("--in-flight %q: want a comma list of counts, 1 or more", inFlight)
		}
		flights = append(flights, f)
	}
	if len(flights) == 0 {
		return fmt.Errorf("--in-flight: want at least one count")
	}
	d, err := time.ParseDuration(duration)
	if err != nil || d <= 0 {
		return fmt.Errorf("--duration %q: want a positive duration", duration)
	}

	fmt.Printf("calltun bench: both ends of a link in this process, over loopback, the\n"+
		"tunnel device in memory -- no root, no TUN device, nothing leaves the host.\n"+
		"CPU per frame is the two ends together. Frames of %d bytes, GOMAXPROCS %d.\n"+
		"In flight: frames the sender may have outstanding; 1 is a link the network\n"+
		"limits, more is the sender working the receiver as hard as it goes.\n\n", n, runtime.GOMAXPROCS(0))
	fmt.Println("in-flight  frames/s  Mbit/s  CPU/frame  cores")
	var lost, short int64
	for _, f := range flights {
		r, err := benchRow(ctx, n, f, d)
		if err != nil {
			return fmt.Errorf("in flight %d: %w", f, err)
		}
		mbit := r.fps() * float64(n) * 8 / 1e6
		fmt.Printf("%9d %10.0f %7.1f %9.1f us %6.2f", f, r.fps(), mbit, r.perFrame(), r.cores())
		if r.lost > 0 || r.short > 0 {
			fmt.Printf("  (lost %d, short %d)", r.lost, r.short)
		}
		fmt.Println()
		lost, short = lost+r.lost, short+r.short
	}
	if lost > 0 || short > 0 {
		return fmt.Errorf("%d frames never arrived and %d came short: more in flight than the path holds, or the receiver fell behind", lost, short)
	}
	return nil
}
