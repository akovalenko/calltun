package cli

// relay-probe against the in-process relay: a relay that stays up carries
// every exchange; one that goes silent mid-probe — what a blackholing
// network does to the session — is reported with the gap it died in.

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var relayProbeTestTimes = []time.Duration{200 * time.Millisecond, 600 * time.Millisecond}

const relayProbeTestWindow = 150 * time.Millisecond

// A relay that stays up carries every exchange, at each probe time.
func TestRelayProbeAlive(t *testing.T) {
	relay := startRelay(t)
	res := probeRelay(context.Background(), relay.url, relayProbeTestTimes, relayProbeTestWindow, relayProbeSDP(200))
	if res.err != nil {
		t.Fatalf("probe: %v", res.err)
	}
	if len(res.probes) != len(relayProbeTestTimes) {
		t.Fatalf("%d probes, want %d", len(res.probes), len(relayProbeTestTimes))
	}
	for i := range res.probes {
		if p := &res.probes[i]; !p.ok() || !p.pubOK || !p.pingOK {
			t.Fatalf("probe at %s: %+v", p.at, *p)
		}
	}
	if got := res.verdict(); got != "alive through 600ms" {
		t.Fatalf("verdict %q", got)
	}
}

// A relay that goes silent between two probes: the first exchange goes
// through whole, at the second nothing arrives any more — neither the
// DM nor the answer. (Its ping is not asserted: the websocket transport
// answers pings on its own, where a blackholing network would not.)
func TestRelayProbeDiesMidway(t *testing.T) {
	relay := newFakeRelay()
	relay.listen(t, "127.0.0.1:0")
	relay.dieIn(400 * time.Millisecond)
	res := probeRelay(context.Background(), relay.url, relayProbeTestTimes, relayProbeTestWindow, relayProbeSDP(200))
	if res.err != nil {
		t.Fatalf("probe: %v", res.err)
	}
	if len(res.probes) != 2 || !res.probes[0].ok() {
		t.Fatalf("the first exchange must go through: %+v", res.probes)
	}
	if p := &res.probes[1]; p.offerOK || p.answerOK {
		t.Fatalf("the silent relay must carry nothing: %+v", *p)
	}
	if got := res.verdict(); got != "dies between 200ms and 600ms" {
		t.Fatalf("verdict %q", got)
	}
}

// A relay that refuses the wrap itself — it keeps no events of calltun's
// kind — is reported in its own words, not as one that went quiet.
func TestRelayProbeRefused(t *testing.T) {
	relay := startRelay(t)
	relay.refuseReason = "blocked: we only accept kind 1059 events"
	res := probeRelay(context.Background(), relay.url, relayProbeTestTimes, relayProbeTestWindow, relayProbeSDP(200))
	want := "refused the wrap at 200ms: msg: blocked: we only accept kind 1059 events"
	if res.err == nil || res.err.Error() != want {
		t.Fatalf("probe came to %v, want %q", res.err, want)
	}
	var out bytes.Buffer
	printRelayProbe(&out, []*relayResult{res}, relayProbeTestTimes, false)
	if !strings.Contains(out.String(), relay.url+"  "+want) {
		t.Fatalf("report:\n%s", out.String())
	}
}

// The report puts the best relay first, labels the columns with the real
// probe times, marks what each exchange came to, and hands back a
// --relays value for each probe time.
func TestRelayProbeReport(t *testing.T) {
	good := startRelay(t)
	bad := newFakeRelay()
	bad.listen(t, "127.0.0.1:0")
	bad.dieIn(400 * time.Millisecond)
	probe := func(url string) *relayResult {
		return probeRelay(context.Background(), url, relayProbeTestTimes, relayProbeTestWindow, relayProbeSDP(200))
	}
	results := []*relayResult{
		{url: "ws://" + reserveAddr(t), err: errors.New("connect: connection refused")},
		probe(bad.url),
		probe(good.url),
	}
	sortRelayResults(results)
	if results[0].url != good.url || results[1].url != bad.url || results[2].err == nil {
		t.Fatalf("not best first: %s, %s, %v", results[0].url, results[1].url, results[2].err)
	}

	var out bytes.Buffer
	printRelayProbe(&out, results, relayProbeTestTimes, false)
	for _, want := range []string{
		"@200ms @600ms",
		"ok     ok  alive through 600ms", // the good relay: both exchanges
		"ok     --  dies between 200ms and 600ms",
		"connect: connection refused",
		"carried an exchange at 600ms (1 of 3): --relays " + good.url,
		"carried an exchange at 200ms (2 of 3): --relays " + good.url + "," + bad.url,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, out.String())
		}
	}
}

// The command end to end: exit 0 when a relay carries an exchange at the
// last probe, 1 when none does — and for arguments that cannot probe,
// as the other subcommands' refusals.
func TestRelayProbeCommand(t *testing.T) {
	good := startRelay(t)
	dead := "ws://" + reserveAddr(t)
	code, out := runMain(t, "relay-probe", "--relays", dead+","+good.url, "--at", "0.2,0.6", "--window", "0.15s")
	if code != 0 || !strings.Contains(out, "--relays "+good.url) {
		t.Fatalf("code %d, output:\n%s", code, out)
	}
	code, out = runMain(t, "relay-probe", "--relays", dead, "--at", "0.2", "--window", "0.15s")
	if code != 1 {
		t.Fatalf("a relay that carries nothing must fail the probe: code %d, output:\n%s", code, out)
	}
	// (The refusal itself goes to the log, like every subcommand's.)
	for _, bad := range [][]string{
		{"--relays", good.url, "--at", "0.6,0.2"},                      // descending
		{"--relays", good.url, "--at", "0.2,0.4", "--window", "0.15s"}, // closer than two windows
		{"--relays", good.url, "--window", "0s"},                       // no window at all
	} {
		if code := runMainCode(t, append([]string{"relay-probe"}, bad...)...); code != 1 {
			t.Errorf("%v: want a refusal (1), got %d", bad, code)
		}
	}
}

// runMainCode is runMain for calls whose output is not looked at.
func runMainCode(t *testing.T, args ...string) int {
	t.Helper()
	code, _ := runMain(t, args...)
	return code
}
