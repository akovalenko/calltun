package cli

import (
	"io"
	"os"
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
