package redact

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

const escapedTextFixturePath = "testdata/escaped_text.yaml"

//go:embed testdata/escaped_text.yaml
var escapedTextFixtureData []byte

type escapedTextFixtures struct {
	Depth int `yaml:"depth"`
	Deep  struct {
		Layers    []int    `yaml:"layers"`
		Values    []string `yaml:"values"`
		Spellings []string `yaml:"spellings"`
	} `yaml:"deep"`
	RequiredValues []string `yaml:"required_values"`
	Values         []struct {
		Name string `yaml:"name"`
		Text string `yaml:"text"`
	} `yaml:"values"`
	RequiredSpellings []string         `yaml:"required_spellings"`
	Spellings         []escapeSpelling `yaml:"spellings"`
	RequiredCases     []string         `yaml:"required_cases"`
	Cases             []struct {
		Name  string `yaml:"name"`
		Input string `yaml:"input"`
		Want  string `yaml:"want"`
	} `yaml:"cases"`
	RequiredLinear []string `yaml:"required_linear"`
	Linear         []struct {
		Name string `yaml:"name"`
		Unit string `yaml:"unit"`
	} `yaml:"linear"`
}

// escapeSpelling is a way to write a JSON string.
type escapeSpelling struct {
	Name    string `yaml:"name"`
	Slashes bool   `yaml:"slashes"` // "/" as "\/"
	Unicode string `yaml:"unicode"` // these characters as \uXXXX
	Every   bool   `yaml:"every"`   // every character as \uXXXX
	Upper   bool   `yaml:"upper"`   // with capitals in the number
}

func (s escapeSpelling) write(text string) string {
	var out strings.Builder
	for _, r := range text {
		switch {
		case s.Every || strings.ContainsRune(s.Unicode, r):
			format := `\u%04x`
			if s.Upper {
				format = `\u%04X`
			}
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&out, format, unit)
			}
		case s.Slashes && r == '/':
			out.WriteString(`\/`)
		default:
			var plain bytes.Buffer
			encoder := json.NewEncoder(&plain)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(string(r)); err != nil {
				panic(err)
			}
			quoted := strings.TrimSpace(plain.String())
			out.WriteString(quoted[1 : len(quoted)-1])
		}
	}
	return `"` + out.String() + `"`
}

// escapedDocument is a JSON document with a text and something after it.
type escapedDocument struct {
	Text  string `json:"text"`
	After string `json:"after"`
}

func (s escapeSpelling) document(text string) string {
	return `{"text":` + s.write(text) + `,"after":"kept"}`
}

func loadEscapedTextFixtures(t *testing.T) escapedTextFixtures {
	t.Helper()
	var fixtures escapedTextFixtures
	decoder := yaml.NewDecoder(bytes.NewReader(escapedTextFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixtures); err != nil {
		t.Fatalf("parse %s: %v; fix the YAML", escapedTextFixturePath, err)
	}
	var values, spellings, cases, linear []string
	for _, row := range fixtures.Values {
		values = append(values, row.Name)
	}
	for _, row := range fixtures.Spellings {
		spellings = append(spellings, row.Name)
	}
	for _, row := range fixtures.Cases {
		cases = append(cases, row.Name)
	}
	for _, row := range fixtures.Linear {
		linear = append(linear, row.Name)
	}
	for _, family := range []struct {
		name            string
		required, names []string
	}{
		{"values", fixtures.RequiredValues, values},
		{"spellings", fixtures.RequiredSpellings, spellings},
		{"cases", fixtures.RequiredCases, cases},
		{"linear", fixtures.RequiredLinear, linear},
	} {
		if err := requireFixtureNames(escapedTextFixturePath, family.name, family.required, family.names); err != nil {
			t.Fatal(err)
		}
	}
	return fixtures
}

func escapedTextRedactors(t *testing.T) map[string]*DefaultRedactor {
	t.Helper()
	own := []UserPattern{{ID: "own_project", Category: CategoryProject, Pattern: `Bluebird/\d`, Replacement: "<MY_PROJECT>"}}
	redactors := map[string]*DefaultRedactor{}
	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		for _, level := range []RedactionLevel{Minimal, Standard} {
			r, err := newRedactorWithEngine(e, level, own, XDGPaths{})
			if err != nil {
				t.Fatal(err)
			}
			redactors[string(e.Identity())+"/"+level.String()] = r.(*DefaultRedactor)
		}
	}
	return redactors
}

// TestEscapedTextRedactsLikePlainText writes every value in every spelling and
// at every depth, and compares with what the plain text gives.
func TestEscapedTextRedactsLikePlainText(t *testing.T) {
	fixtures := loadEscapedTextFixtures(t)
	for name, redactor := range escapedTextRedactors(t) {
		for _, value := range fixtures.Values {
			want := redactor.RedactText(value.Text)
			for _, spelling := range fixtures.Spellings {
				var layers []int
				for depth := range fixtures.Depth {
					layers = append(layers, depth+1)
				}
				if slices.Contains(fixtures.Deep.Values, value.Name) && slices.Contains(fixtures.Deep.Spellings, spelling.Name) {
					layers = append(layers, fixtures.Deep.Layers...)
				}
				for _, depth := range layers {
					text := value.Text
					for range depth {
						text = spelling.document(text)
					}
					output := redactor.RedactText(text)
					got := output
					for layer := range depth {
						var document escapedDocument
						if err := json.Unmarshal([]byte(got), &document); err != nil {
							t.Errorf("%s/%s/%s/%d: layer %d is not JSON: %v\n%s\nread from\n%s", name, value.Name, spelling.Name, depth, layer, err, output, text)
							break
						}
						if document.After != "kept" {
							t.Errorf("%s/%s/%s/%d: the text after the value changed: %s", name, value.Name, spelling.Name, depth, output)
						}
						got = document.Text
					}
					if withoutSpaces(got) != withoutSpaces(want) {
						t.Errorf("%s/%s/%s/%d:\n got %q\nwant %q\nin %s\nread from %s", name, value.Name, spelling.Name, depth, got, want, output, text)
					}
				}
			}
		}
	}
}

// TestEscapedTextTooDeepIsRefused nests one escape in another more often than a
// text is decoded. What it would become is not known, so nothing of it is given
// out.
func TestEscapedTextTooDeepIsRefused(t *testing.T) {
	nested := func(depth int) string {
		return `{"to":"dana\u005c` + strings.Repeat("u005c", depth-2) + `u0040example.com"}`
	}
	for name, redactor := range escapedTextRedactors(t) {
		input := nested(maxEscapeDepth)
		if got, err := redactor.RedactTextChecked(input); err != nil || redactor.level != Minimal && !strings.Contains(got, "<EMAIL>") {
			t.Errorf("%s: %d layers: got %q, err %v", name, maxEscapeDepth, got, err)
		}
		input = nested(maxEscapeDepth + 1)
		if got, err := redactor.RedactTextChecked(input); got != "" || !errors.Is(err, ErrInputEscapedTooOften) {
			t.Errorf("%s: %d layers: got %q, err %v", name, maxEscapeDepth+1, got, err)
		}
		if got := redactor.RedactText(input); got != "<REDACTED>" {
			t.Errorf("%s: RedactText gave %q", name, got)
		}
	}
}

func withoutSpaces(text string) string { return strings.Join(strings.Fields(text), "") }

func TestEscapedTextCases(t *testing.T) {
	fixtures := loadEscapedTextFixtures(t)
	for name, redactor := range escapedTextRedactors(t) {
		if redactor.level == Minimal {
			continue // most of these values are redacted from standard on
		}
		for _, c := range fixtures.Cases {
			got := redactor.RedactText(c.Input)
			if got != c.Want {
				t.Errorf("%s/%s: RedactText(%s)\n got %s\nwant %s", name, c.Name, c.Input, got, c.Want)
			}
			if json.Valid([]byte(c.Input)) && !json.Valid([]byte(got)) {
				t.Errorf("%s/%s: the result is not JSON: %s", name, c.Name, got)
			}
			if again := redactor.RedactText(got); again != got {
				t.Errorf("%s/%s: a second pass changed %s to %s", name, c.Name, got, again)
			}
		}
	}
}

// TestEscapedTextMatchesNameTheInput pins what Detect promises for a match in
// decoded text: it is a part of the input, in order, and counted once.
func TestEscapedTextMatchesNameTheInput(t *testing.T) {
	redactor := mustNewRedactor(t, Standard, nil)
	for _, c := range loadEscapedTextFixtures(t).Cases {
		matches := redactor.Detect(c.Input)
		if !slices.IsSortedFunc(matches, func(a, b Match) int { return a.Offset - b.Offset }) {
			t.Errorf("%s: matches are not in order: %+v", c.Name, matches)
		}
		for i, match := range matches {
			if match.MatchedText != c.Input[match.Offset:match.Offset+match.Length] {
				t.Errorf("%s: %+v does not name the input", c.Name, match)
			}
			if slices.ContainsFunc(matches[:i], func(other Match) bool {
				return other.Rule == match.Rule && other.Offset == match.Offset
			}) {
				t.Errorf("%s: %+v is reported twice", c.Name, match)
			}
		}
	}
}

func TestEscapedTextScanIsLinear(t *testing.T) {
	const small, factor = 1 << 17, 8
	redactor := mustNewRedactor(t, Standard, nil)
	measure := func(input string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			started := time.Now()
			redactor.RedactText(input)
			best = min(best, time.Since(started))
		}
		return best
	}
	for _, c := range loadEscapedTextFixtures(t).Linear {
		input := func(size int) string { return `"` + strings.Repeat(c.Unit, size/len(c.Unit)) + `"` }
		before, after := measure(input(small)), measure(input(small*factor))
		// Quadratic time grows by factor squared. The margin is for the clock.
		if after > 4*factor*max(before, time.Millisecond) {
			t.Errorf("%s: %s for %d bytes and %s for %d times as many", c.Name, before, small, after, factor)
		}
	}
}
