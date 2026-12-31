package redact

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A scan that stands still never returns, so every text here is read under a
// time limit. It is far above what a busy machine needs for one short text.
const (
	privateKeyTextLimit = 10 * time.Second
	// privateKeyRandomTexts is how many random texts a normal run reads. Set
	// REDACT_PRIVATE_KEY_TEXTS and REDACT_PRIVATE_KEY_SEED for a longer one.
	privateKeyRandomTexts = 20_000
	privateKeyMaxPieces   = 14
)

// inTime returns what read returns, and stops the test when it does not return.
func inTime(t *testing.T, text string, read func() string) string {
	t.Helper()
	done := make(chan string, 1)
	go func() { done <- read() }()
	limit := time.NewTimer(privateKeyTextLimit)
	defer limit.Stop()
	select {
	case got := <-done:
		return got
	case <-limit.C:
		t.Fatalf("no answer in %s for %q", privateKeyTextLimit, text)
		return ""
	}
}

func TestPrivateKeyScanPassesEscapedHyphens(t *testing.T) {
	fixtures := loadPrivateKeyFixtures(t)
	for name, redactor := range privateKeyRedactors(t) {
		if redactor.level == Maximum {
			continue // its entropy test replaces the made-up checksum too
		}
		for _, c := range fixtures.EscapedHyphens {
			t.Run(c.Name+"/"+name, func(t *testing.T) {
				keys := newMadeUpKeys(c.Name)
				input, want := keys.fill(c.Input), keys.fill(c.Want)
				if got := inTime(t, input, func() string { return redactor.RedactText(input) }); got != want {
					t.Errorf("RedactText(%s)\n got %s\nwant %s", input, got, want)
				}
				document, err := json.Marshal([]string{input})
				if err != nil {
					t.Fatal(err)
				}
				inTime(t, string(document), func() string { return string(RedactJSONDocBytes(redactor, document)) })
				inTime(t, string(document), func() string { return redactor.RedactText(string(document)) })
			})
		}
	}
}

// TestPrivateKeyScanReturnsForRandomTexts joins what the scan looks at in random
// order. Both engines must return, with the same text and without a BEGIN line.
func TestPrivateKeyScanReturnsForRandomTexts(t *testing.T) {
	number := func(name string, fallback uint64) uint64 {
		text, ok := os.LookupEnv(name)
		if !ok {
			return fallback
		}
		value, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return value
	}
	texts, seed := number("REDACT_PRIVATE_KEY_TEXTS", privateKeyRandomTexts), number("REDACT_PRIVATE_KEY_SEED", 1)
	pieces := loadPrivateKeyFixtures(t).ScanPieces
	redactors := make([]Redactor, 0, 2)
	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		redactor, err := newRedactorWithEngine(e, Minimal, nil, XDGPaths{})
		if err != nil {
			t.Fatal(err)
		}
		redactors = append(redactors, redactor)
	}
	random := rand.New(rand.NewPCG(seed, 2))
	keys := &madeUpKeys{random: random}
	for number := range texts {
		keys.pieces = nil // nothing here looks for them
		var text strings.Builder
		for range 2 + random.IntN(privateKeyMaxPieces-1) {
			text.WriteString(keys.fill(pieces[random.IntN(len(pieces))]))
		}
		input := text.String()
		first := inTime(t, input, func() string { return redactors[0].RedactText(input) })
		second := inTime(t, input, func() string { return redactors[1].RedactText(input) })
		if first != second {
			t.Fatalf("text %d of seed %d: the engines disagree on %q\n%q\n%q", number, seed, input, first, second)
		}
		if strings.Contains(first, "BEGIN ") {
			t.Fatalf("text %d of seed %d: a BEGIN line is left of %q in %q", number, seed, input, first)
		}
	}
}
