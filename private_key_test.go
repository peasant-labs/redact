package redact

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const privateKeyFixturePath = "testdata/private_key.yaml"

//go:embed testdata/private_key.yaml
var privateKeyFixtureData []byte

type privateKeyTextFixture struct {
	Name  string `yaml:"name"`
	Input string `yaml:"input"`
	Want  string `yaml:"want"`
	// Standard marks a text that another rule changes too, from this level.
	Standard bool `yaml:"standard"`
}

type privateKeyFixtures struct {
	RequiredKeys []string `yaml:"required_keys"`
	Keys         []struct {
		Name  string   `yaml:"name"`
		Lines []string `yaml:"lines"`
	} `yaml:"keys"`
	RequiredLayouts []string           `yaml:"required_layouts"`
	Layouts         []privateKeyLayout `yaml:"layouts"`
	RequiredCuts    []string           `yaml:"required_cuts"`
	Cuts            []privateKeyCut    `yaml:"cuts"`
	RequiredAround  []string           `yaml:"required_around"`
	Around          []struct {
		Name   string `yaml:"name"`
		Before string `yaml:"before"`
		After  string `yaml:"after"`
	} `yaml:"around"`
	RequiredCases          []string                `yaml:"required_cases"`
	Cases                  []privateKeyTextFixture `yaml:"cases"`
	RequiredUnchanged      []string                `yaml:"required_unchanged"`
	Unchanged              []privateKeyTextFixture `yaml:"unchanged"`
	RequiredMarkersInProse []string                `yaml:"required_markers_in_prose"`
	MarkersInProse         []privateKeyTextFixture `yaml:"markers_in_prose"`
	RequiredJSON           []string                `yaml:"required_json"`
	JSON                   []privateKeyTextFixture `yaml:"json"`
	RequiredLinear         []string                `yaml:"required_linear"`
	Linear                 []struct {
		Name  string `yaml:"name"`
		First string `yaml:"first"`
		Unit  string `yaml:"unit"`
		Last  string `yaml:"last"`
	} `yaml:"linear"`
	RequiredEscapedHyphens []string                `yaml:"required_escaped_hyphens"`
	EscapedHyphens         []privateKeyTextFixture `yaml:"escaped_hyphens"`
	ScanPieces             []string                `yaml:"scan_pieces"`
}

// privateKeyDocument is a JSON document that holds a text.
type privateKeyDocument struct {
	Text string `json:"text"`
}

type privateKeyLayout struct {
	Name   string `yaml:"name"`
	First  string `yaml:"first"`
	Prefix string `yaml:"prefix"`
	Suffix string `yaml:"suffix"`
	Join   string `yaml:"join"`
	// BodyOnly leaves out keys with header lines, which need lines.
	BodyOnly bool `yaml:"body_only"`
}

type privateKeyCut struct {
	Name      string `yaml:"name"`
	DropFirst int    `yaml:"drop_first"`
	DropLast  int    `yaml:"drop_last"`
	KeepFirst int    `yaml:"keep_first"`
	KeepLast  int    `yaml:"keep_last"`
}

func (c privateKeyCut) of(lines []string) []string {
	switch {
	case c.KeepFirst > 0:
		return lines[:c.KeepFirst]
	case c.KeepLast > 0:
		return lines[len(lines)-c.KeepLast:]
	}
	return lines[c.DropFirst : len(lines)-c.DropLast]
}

func loadPrivateKeyFixtures(t *testing.T) privateKeyFixtures {
	t.Helper()
	var fixtures privateKeyFixtures
	decoder := yaml.NewDecoder(bytes.NewReader(privateKeyFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixtures); err != nil {
		t.Fatalf("parse %s: %v; fix the YAML", privateKeyFixturePath, err)
	}
	textNames := func(rows []privateKeyTextFixture) []string {
		return fixtureNames(rows, func(row privateKeyTextFixture) string { return row.Name })
	}
	var keys, layouts, cuts, around, linear []string
	for _, row := range fixtures.Keys {
		keys = append(keys, row.Name)
	}
	for _, row := range fixtures.Layouts {
		layouts = append(layouts, row.Name)
	}
	for _, row := range fixtures.Cuts {
		cuts = append(cuts, row.Name)
	}
	for _, row := range fixtures.Around {
		around = append(around, row.Name)
	}
	for _, row := range fixtures.Linear {
		linear = append(linear, row.Name)
	}
	for _, family := range []struct {
		name            string
		required, names []string
	}{
		{"keys", fixtures.RequiredKeys, keys},
		{"layouts", fixtures.RequiredLayouts, layouts},
		{"cuts", fixtures.RequiredCuts, cuts},
		{"around", fixtures.RequiredAround, around},
		{"cases", fixtures.RequiredCases, textNames(fixtures.Cases)},
		{"unchanged", fixtures.RequiredUnchanged, textNames(fixtures.Unchanged)},
		{"markers_in_prose", fixtures.RequiredMarkersInProse, textNames(fixtures.MarkersInProse)},
		{"json", fixtures.RequiredJSON, textNames(fixtures.JSON)},
		{"linear", fixtures.RequiredLinear, linear},
		{"escaped_hyphens", fixtures.RequiredEscapedHyphens, textNames(fixtures.EscapedHyphens)},
	} {
		if err := requireFixtureNames(privateKeyFixturePath, family.name, family.required, family.names); err != nil {
			t.Fatal(err)
		}
	}
	return fixtures
}

var privateKeyTemplate = regexp.MustCompile(`\{(begin|end|key|hex|iv)(?: ([A-Z0-9 ]+))?\}`)

// madeUpKeys fills in templates. It remembers every piece of key text it made,
// so a test can look for them in the output.
type madeUpKeys struct {
	random *rand.Rand
	pieces []string
}

func newMadeUpKeys(name string) *madeUpKeys {
	seed := uint64(0)
	for _, c := range []byte(name) {
		seed = seed*31 + uint64(c)
	}
	return &madeUpKeys{random: rand.New(rand.NewPCG(seed, 1))}
}

func (m *madeUpKeys) fill(template string) string {
	return privateKeyTemplate.ReplaceAllStringFunc(template, func(found string) string {
		groups := privateKeyTemplate.FindStringSubmatch(found)
		kind, detail := groups[1], groups[2]
		alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		if kind != "key" {
			alphabet = "0123456789abcdef"
		}
		if size, err := strconv.Atoi(detail); err == nil {
			var piece strings.Builder
			for range size {
				piece.WriteByte(alphabet[m.random.IntN(len(alphabet))])
			}
			if kind != "iv" {
				m.pieces = append(m.pieces, piece.String())
			}
			return piece.String()
		}
		block := ""
		if name, isBlock := strings.CutSuffix(detail, " BLOCK"); isBlock {
			detail, block = name, " BLOCK"
		}
		if detail != "" {
			detail += " "
		}
		return "-----" + strings.ToUpper(kind) + " " + detail + "PRIVATE KEY" + block + "-----"
	})
}

// survivor returns a part of a made-up key that is still in output. Parts of
// five characters are looked for, because a random text rarely holds one.
func (m *madeUpKeys) survivor(output string) string {
	const size = 5
	for _, piece := range m.pieces {
		for i := 0; i+size <= len(piece); i++ {
			if strings.Contains(output, piece[i:i+size]) {
				return piece[i : i+size]
			}
		}
	}
	return ""
}

func (l privateKeyLayout) print(lines []string) string {
	printed := make([]string, len(lines))
	for i, line := range lines {
		number := strconv.Itoa(i + 1)
		prefix := l.Prefix
		if i == 0 && l.First != "" {
			prefix = l.First
		}
		prefix = strings.NewReplacer("{n}", number, "{n6}", fmt.Sprintf("%6s", number)).Replace(prefix)
		printed[i] = prefix + line + l.Suffix
	}
	return strings.Join(printed, l.Join)
}

// privateKeyRedactors are the redactors every key is given to: both engines, at
// each level that is available.
func privateKeyRedactors(t *testing.T) map[string]*DefaultRedactor {
	t.Helper()
	redactors := map[string]*DefaultRedactor{}
	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		for _, level := range []RedactionLevel{Minimal, Standard, Maximum} {
			if level == Maximum && !MaximumAvailable {
				continue
			}
			r, err := newRedactorWithEngine(e, level, nil, XDGPaths{})
			if err != nil {
				t.Fatal(err)
			}
			redactors[string(e.Identity())+"/"+level.String()] = r.(*DefaultRedactor)
		}
	}
	return redactors
}

// TestPrivateKeyLosesEveryLine reads every key format in every layout, whole and
// cut off, with text around it.
func TestPrivateKeyLosesEveryLine(t *testing.T) {
	fixtures := loadPrivateKeyFixtures(t)
	redactor, err := newRedactorWithEngine(goRE2Engine{}, Minimal, nil, XDGPaths{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range fixtures.Keys {
		for _, layout := range fixtures.Layouts {
			if layout.BodyOnly && strings.Contains(strings.Join(key.Lines, "\n"), ": ") {
				continue
			}
			for _, cut := range fixtures.Cuts {
				for _, around := range fixtures.Around {
					name := strings.Join([]string{key.Name, layout.Name, cut.Name, around.Name}, "/")
					keys := newMadeUpKeys(name)
					var lines []string
					for _, line := range cut.of(key.Lines) {
						lines = append(lines, keys.fill(line))
					}
					join := layout.Join
					if join == "" {
						join = "\n"
					}
					input := layout.print(lines)
					if around.Before != "" {
						input = around.Before + join + input + join + around.After
					}
					output := redactor.RedactText(input)
					if part := keys.survivor(output); part != "" {
						t.Errorf("%s: %q is left of the key in\n%s\nread from\n%s", name, part, output, input)
						continue
					}
					if !strings.HasPrefix(output, around.Before) || !strings.HasSuffix(output, around.After) {
						t.Errorf("%s: the text around the key changed:\n%s\nread from\n%s", name, output, input)
					}
					if got := strings.Count(output, privateKeyPlaceholder); got != 1 {
						t.Errorf("%s: %d placeholders in\n%s\nread from\n%s", name, got, output, input)
					}
				}
			}
		}
	}
}

func TestPrivateKeyTexts(t *testing.T) {
	fixtures := loadPrivateKeyFixtures(t)
	redactors := privateKeyRedactors(t)
	for _, c := range append(fixtures.Cases, fixtures.MarkersInProse...) {
		for name, redactor := range redactors {
			t.Run(c.Name+"/"+name, func(t *testing.T) {
				if c.Standard && redactor.level == Minimal {
					t.Skip("another rule of this case starts at standard")
				}
				keys := newMadeUpKeys(c.Name)
				input, want := keys.fill(c.Input), keys.fill(c.Want)
				if redactor.level == Maximum {
					// The entropy test of this level changes the rest too.
					if output := redactor.RedactText(input); keys.survivor(output) != "" {
						t.Errorf("%q is left of the key in %s", keys.survivor(output), output)
					}
					return
				}
				if got := redactor.RedactText(input); got != want {
					t.Errorf("RedactText(%s)\n got %s\nwant %s", input, got, want)
				} else if again := redactor.RedactText(got); again != got {
					t.Errorf("a second pass changed %s to %s", got, again)
				}
				document, err := json.Marshal(privateKeyDocument{Text: input})
				if err != nil {
					t.Fatal(err)
				}
				wantDocument, err := json.Marshal(privateKeyDocument{Text: want})
				if err != nil {
					t.Fatal(err)
				}
				if got := RedactJSONDocBytes(redactor, document); string(got) != string(wantDocument) {
					t.Errorf("RedactJSONDocBytes(%s)\n got %s\nwant %s", document, got, wantDocument)
				}
				// The same document as text, where the line ends are escaped
				// once more.
				var decoded privateKeyDocument
				if err := json.Unmarshal([]byte(redactor.RedactText(string(document))), &decoded); err != nil {
					t.Errorf("the redacted document is not JSON: %v", err)
				} else if part := keys.survivor(decoded.Text); part != "" {
					t.Errorf("%q is left of the key in %s", part, decoded.Text)
				}
			})
		}
	}
}

// TestPrivateKeyInJSON covers the document and the line entry points, and a key
// whose lines are the strings of an array.
func TestPrivateKeyInJSON(t *testing.T) {
	for name, redactor := range privateKeyRedactors(t) {
		if redactor.level == Maximum {
			continue // its entropy test changes the certificate too
		}
		for _, c := range loadPrivateKeyFixtures(t).JSON {
			keys := newMadeUpKeys(c.Name)
			input, want := keys.fill(c.Input), decodeJSONFixture(t, c.Name, keys.fill(c.Want))
			lines, err := RedactJSONLBytes(redactor, []byte(input))
			if err != nil {
				t.Fatal(err)
			}
			for entry, output := range map[string][]byte{
				"RedactJSONDocBytes": RedactJSONDocBytes(redactor, []byte(input)),
				"RedactJSONLBytes":   lines,
			} {
				if got := decodeJSONFixture(t, c.Name, string(output)); !reflect.DeepEqual(got, want) {
					t.Errorf("%s/%s/%s(%s)\n got %v\nwant %v", name, c.Name, entry, input, got, want)
				}
			}
		}
	}
}

// TestPrivateKeyArrayIsCountedOnce pins the count a report shows for a key over
// several strings, and that an observer is told of it.
func TestPrivateKeyArrayIsCountedOnce(t *testing.T) {
	for _, c := range loadPrivateKeyFixtures(t).JSON {
		redactor := mustNewRedactor(t, Minimal, nil)
		keys := newMadeUpKeys(c.Name)
		value := decodeJSONFixture(t, c.Name, keys.fill(c.Input))
		array, ok := value.([]any)
		if !ok {
			continue
		}
		_, want := replacePrivateKeyLines(array)
		for _, element := range array {
			if member, ok := element.(map[string]any); ok {
				want += len(member)
			}
		}
		redactor.RedactJSON(value)
		if got := redactor.Report().Counts[privateKeyRuleID]; got != want {
			t.Errorf("%s: Report counts %d keys, want %d", c.Name, got, want)
		}
	}
}

func TestPrivateKeyLeavesOtherTextAlone(t *testing.T) {
	fixtures := loadPrivateKeyFixtures(t)
	for name, redactor := range privateKeyRedactors(t) {
		if redactor.level == Maximum {
			continue // its entropy test replaces long base64 of any kind
		}
		for _, c := range fixtures.Unchanged {
			if got := redactor.RedactText(c.Input); got != c.Input {
				t.Errorf("%s/%s: RedactText(%q) = %q", name, c.Name, c.Input, got)
			}
		}
	}
}

// TestPrivateKeyIsOneMatch pins what Detect tells a caller that shows findings:
// one match for a key, over all of it.
func TestPrivateKeyIsOneMatch(t *testing.T) {
	fixtures := loadPrivateKeyFixtures(t)
	redactor := mustNewRedactor(t, Standard, nil)
	for _, key := range fixtures.Keys {
		keys := newMadeUpKeys(key.Name)
		text := keys.fill(strings.Join(key.Lines, "\n"))
		matches := redactor.Detect("before\n" + text + "\nafter")
		if len(matches) == 0 || matches[0].Rule != privateKeyRuleID || matches[0].MatchedText != text {
			t.Errorf("%s: Detect = %+v", key.Name, matches)
			continue
		}
		for _, match := range matches[1:] {
			if match.Rule == privateKeyRuleID {
				t.Errorf("%s: a second match %+v", key.Name, match)
			}
		}
	}
}

// TestPrivateKeyInTheRecoveryPath covers the path that applies every rule after
// a panic. It does not call filters or finders, and must still take the key.
func TestPrivateKeyInTheRecoveryPath(t *testing.T) {
	for _, c := range loadPrivateKeyFixtures(t).Cases {
		keys := newMadeUpKeys(c.Name)
		output := applyAllRules(keys.fill(c.Input))
		if part := keys.survivor(output); part != "" {
			t.Errorf("%s: %q is left of the key in %s", c.Name, part, output)
		}
	}
}

func TestPrivateKeyScanIsLinear(t *testing.T) {
	const small, factor = 1 << 18, 8
	redactor := mustNewRedactor(t, Minimal, nil)
	measure := func(input string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			started := time.Now()
			redactor.RedactText(input)
			best = min(best, time.Since(started))
		}
		return best
	}
	for _, c := range loadPrivateKeyFixtures(t).Linear {
		keys := newMadeUpKeys(c.Name)
		first, unit, last := keys.fill(c.First), keys.fill(c.Unit), keys.fill(c.Last)
		build := func(size int) string { return first + strings.Repeat(unit, size/len(unit)) + last }
		before, after := measure(build(small)), measure(build(small*factor))
		// Quadratic time grows by factor squared. The margin is for the clock.
		if after > 4*factor*max(before, time.Millisecond) {
			t.Errorf("%s: %s for %d bytes and %s for %d times as many", c.Name, before, small, after, factor)
		}
	}
}
