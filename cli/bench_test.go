package cli

// Bench tests: the rows against themselves, in this process. The bench
// turns the logger down, so every test that runs it puts the level back
// the way the suite had it.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// benchRowLine is what one row of the bench's output says.
type benchRowLine struct {
	inFlight                   int
	fps, mbit, perFrame, cores float64
}

func parseBenchRows(t *testing.T, out string) []benchRowLine {
	t.Helper()
	var rows []benchRowLine
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, " ") {
			continue
		}
		var r benchRowLine
		var unit string
		n, err := fmt.Sscanf(line, "%d %f %f %f %s %f", &r.inFlight, &r.fps, &r.mbit, &r.perFrame, &unit, &r.cores)
		if err != nil || n != 6 || unit != "us" {
			t.Fatalf("row %q: %d fields read, %v", line, n, err)
		}
		if strings.Contains(line, "lost") || strings.Contains(line, "short") {
			t.Errorf("row %q reports frames that did not arrive whole", strings.TrimSpace(line))
		}
		rows = append(rows, r)
	}
	return rows
}

// The bench measures itself end to end: a link per row, over loopback,
// with nothing but this process involved -- no device, no root.
func TestBenchRows(t *testing.T) {
	defer logLevel.Set(logLevel.Level())
	code, out := runMain(t, "bench", "--duration", "300ms", "--in-flight", "1,16")
	if code != 0 {
		t.Fatalf("code %d, output:\n%s", code, out)
	}
	rows := parseBenchRows(t, out)
	if len(rows) != 2 || rows[0].inFlight != 1 || rows[1].inFlight != 16 {
		t.Fatalf("rows %+v, want one at 1 in flight and one at 16", rows)
	}
	for _, r := range rows {
		if r.fps <= 0 || r.perFrame <= 0 || r.cores <= 0 {
			t.Errorf("row %+v: nothing moved", r)
		}
		// Mbit/s is the frames a second times the default frame's bits.
		if want := r.fps * 1360 * 8 / 1e6; math.Abs(r.mbit-want) > 0.06 {
			t.Errorf("row %+v: %.1f Mbit/s, want %.1f", r, r.mbit, want)
		}
	}
	if want := "GOMAXPROCS " + strconv.Itoa(runtime.GOMAXPROCS(0)) + "."; !strings.Contains(out, want) {
		t.Errorf("the header does not say %q:\n%s", want, out)
	}
	if got := logLevel.Level(); got != slog.LevelWarn {
		t.Errorf("after the bench the log level is %v, want warn: the rows are the output", got)
	}
}

// The rows are the output; -v and CALLTUN_VERBOSE ask for the ends' log
// instead -- a line per frame.
func TestBenchLogLevel(t *testing.T) {
	t.Setenv("CALLTUN_VERBOSE", "")
	if got := benchLogLevel(false); got != slog.LevelWarn {
		t.Errorf("quiet: %v, want warn", got)
	}
	if got := benchLogLevel(true); got != slog.LevelDebug {
		t.Errorf("-v: %v, want debug", got)
	}
	t.Setenv("CALLTUN_VERBOSE", "1")
	if got := benchLogLevel(false); got != slog.LevelDebug {
		t.Errorf("CALLTUN_VERBOSE: %v, want debug", got)
	}
}

// The sender may have only as many frames outstanding as there were
// credits: an arrival gives exactly one back, stop ends it for good, and
// Close lets a waiting Read go.
func TestBenchSourceCredits(t *testing.T) {
	const size = 1360
	credits := make(chan struct{}, 3)
	for range 3 {
		credits <- struct{}{}
	}
	src := newBenchSource(size, credits)
	dst := newBenchSink(size, credits)
	defer src.Close()
	defer dst.Close()
	buf := make([]byte, readBufSize)

	for want := int64(1); want <= 3; want++ {
		n, err := src.Read(buf)
		if err != nil || n != size || src.sent.Load() != want {
			t.Fatalf("frame %d: n %d, err %v, sent %d", want, n, err, src.sent.Load())
		}
	}
	read := func() <-chan int {
		ch := make(chan int, 1)
		go func() {
			n, _ := src.Read(buf)
			ch <- n
		}()
		return ch
	}
	waiting := read()
	select {
	case <-waiting:
		t.Fatal("a fourth frame went out on three credits")
	case <-time.After(100 * time.Millisecond):
	}

	// A short frame is counted as such, and gives its credit back all the same.
	if n, err := dst.Write(buf[:size-1]); err != nil || n != size-1 {
		t.Fatalf("sink write: n %d, err %v", n, err)
	}
	select {
	case n := <-waiting:
		if n != size {
			t.Fatalf("the frame after an arrival is %d bytes", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an arrival gave no credit back")
	}
	if dst.arrived.Load() != 1 || dst.short.Load() != 1 || src.sent.Load() != 4 {
		t.Fatalf("arrived %d, short %d, sent %d", dst.arrived.Load(), dst.short.Load(), src.sent.Load())
	}

	// Stopped for good -- with a credit to take or without.
	credits <- struct{}{}
	src.stop()
	if n, err := src.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("after stop: n %d, err %v, want EOF", n, err)
	}
	if _, err := src.Write(buf); err == nil {
		t.Fatal("the sending end wrote to its device")
	}

	// Close lets go of a Read that waits for a credit, and of the sink's.
	for _, d := range []interface {
		Read([]byte) (int, error)
		Close() error
	}{
		newBenchSource(size, make(chan struct{})),
		newBenchSink(size, make(chan struct{})),
	} {
		errs := make(chan error, 1)
		go func() {
			_, err := d.Read(buf)
			errs <- err
		}()
		d.Close()
		d.Close() // twice is not one time too many
		select {
		case err := <-errs:
			if err != io.ErrClosedPipe {
				t.Fatalf("%T: err %v, want a closed pipe", d, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%T: Close left a Read waiting", d)
		}
	}
}

func TestIsLoopbackInterface(t *testing.T) {
	for name, want := range map[string]bool{
		"lo": true, "lo0": true, "route4": true, "route6": true,
		"eth0": false, "wlan0": false, "loopback0": false, "": false,
	} {
		if got := isLoopbackInterface(name); got != want {
			t.Errorf("isLoopbackInterface(%q) = %v", name, got)
		}
	}
}

// A flag that says nothing usable is refused before a link is made, and
// with nothing on stdout.
func TestBenchFlags(t *testing.T) {
	defer logLevel.Set(logLevel.Level())
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"unknown flag", []string{"--bogus"}, 2},
		{"frame under two bytes", []string{"--size", "1"}, 1},
		{"frame over the budget", []string{"--size", "1385"}, 1},
		{"frame not a number", []string{"--size", "big"}, 1},
		{"in flight zero", []string{"--in-flight", "1,0"}, 1},
		{"in flight empty", []string{"--in-flight", ","}, 1},
		{"in flight not a number", []string{"--in-flight", "many"}, 1},
		{"duration zero", []string{"--duration", "0"}, 1},
		{"duration not a duration", []string{"--duration", "soon"}, 1},
	} {
		var code int
		var out string
		captureStderr(t, func() { code, out = runMain(t, append([]string{"bench"}, tc.args...)...) })
		if code != tc.want || out != "" {
			t.Errorf("%s: code %d, stdout %q; want %d and nothing", tc.name, code, out, tc.want)
		}
		err := cmdBench(context.Background(), tc.args)
		if tc.want == 2 {
			var ue *usageError
			if !errors.As(err, &ue) {
				t.Errorf("%s: err %v, want a usage error", tc.name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.args[0]) {
			t.Errorf("%s: err %v, want a refusal naming %s", tc.name, err, tc.args[0])
		}
	}
}
