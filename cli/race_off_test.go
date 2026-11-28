//go:build !race

package cli

// raceDetector says whether the test binary is built with -race.
const raceDetector = false
