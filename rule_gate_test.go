package redact

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ruleGateDeclarations is the reviewed prefilter contract for every built-in
// rule gated before regex evaluation. RequiredLiterals is a disjunction;
// RequiredClasses is a conjunction of byte classes that each need one member
// byte; MinMatchBytes is the tightest byte length of any possible match.
var ruleGateDeclarations = map[string]struct {
	literals []string
	classes  []byteSet
	minBytes int
	foldCase bool
}{
	"private_key_block": {
		literals: []string{"PRIVATE KEY", "PuTTY-User-Key-File-2"},
		minBytes: 21,
	},
	"slack_webhook_url": {
		literals: []string{"hooks.slack.com/services/"},
		minBytes: 40,
		foldCase: true,
	},
	"slack_token": {
		literals: []string{"xox"},
		minBytes: 8,
		foldCase: true,
	},
	"stripe_key": {
		literals: []string{"_live_", "_test_"},
		minBytes: 32,
	},
	"github_pat": {
		literals: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		minBytes: 40,
	},
	"aws_access_key": {
		literals: []string{"A3T", "ABIA", "ACCA", "AKIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA"},
		minBytes: 20,
	},
	"gitlab_pat": {
		literals: []string{"glpat-", "gldt-", "glft-", "glsoat-", "glrt-"},
		minBytes: 25,
	},
	"artifactory_api_token": {
		literals: []string{"AKC"},
		minBytes: 13,
	},
	"artifactory_password": {
		literals: []string{"AP"},
		minBytes: 11,
	},
	"email": {
		literals: []string{"@"},
		minBytes: 6,
	},
	"phone_us": {
		classes:  []byteSet{newByteRange('0', '9')},
		minBytes: 12,
	},
	"ssn": {
		literals: []string{"-"},
		classes:  []byteSet{newByteRange('0', '9')},
		minBytes: 11,
	},
	"credit_card": {
		classes:  []byteSet{newByteRange('0', '9')},
		minBytes: 16,
	},
	"ip_address": {
		literals: []string{"."},
		classes:  []byteSet{newByteRange('0', '9')},
		minBytes: 7,
	},
	"claude_project_slug": {
		literals: []string{"-home-", "-Users-"},
		minBytes: 8,
	},
	"docker_image_ref": {
		literals: []string{"FROM", "image:"},
		minBytes: 8,
	},
}

// leadingLiteralPrefixes records the literal the engine can extract from each
// rewritten pattern. The three rewritten vendor rules lead with a literal;
// every other gated rule is documented in gatedRulesWithoutLeadingLiteral.
var leadingLiteralPrefixes = map[string]string{
	"github_pat":     "gh",
	"aws_access_key": "A",
	"gitlab_pat":     "gl",
}

// gatedRulesWithoutLeadingLiteral documents why these patterns keep no leading
// literal. Each reason is a constraint, not a preference: relaxing it would
// change the match set or the redacted output.
var gatedRulesWithoutLeadingLiteral = map[string]string{
	"private_key_block":     "the PEM and PuTTY arms share no literal, so no common prefix exists",
	"slack_webhook_url":     "the scheme must stay in the match and (?i) suppresses prefix extraction",
	"slack_token":           "(?i) suppresses prefix extraction and the literal is already at the head",
	"stripe_key":            "the first byte is r or s, so no literal can lead the pattern",
	"artifactory_api_token": "the leading boundary group is part of the match span",
	"artifactory_password":  "the leading boundary group is part of the match span",
	"email":                 "the local-part character class leads the pattern, so no literal prefix exists",
	"phone_us":              "the optional country-code group leads the pattern, so no literal prefix exists",
	"ssn":                   "the pattern opens with a digit class and its leading boundary is part of the match span",
	"credit_card":           "the pattern opens with a digit group and its leading boundary is part of the match span",
	"ip_address":            "the pattern opens with an octet class and its leading boundary is part of the match span",
	"claude_project_slug":   "the leading boundary group is part of the match span",
	"docker_image_ref":      "the alternation arms FROM and image: share no prefix",
}

func gatedRuleIDs() []string {
	ids := make([]string, 0, len(ruleGateDeclarations))
	for id := range ruleGateDeclarations {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// TestRuleGateStructLayoutUnchanged guards against breaking positional Rule{...}
// struct literals in external callers (see observation_external_test.go).
func TestRuleGateStructLayoutUnchanged(t *testing.T) {
	if got := reflect.TypeFor[Rule]().NumField(); got != 6 {
		t.Fatalf("Rule struct has %d fields, want 6; keep prefilter metadata in ruleGates", got)
	}
}

func TestRuleGateContractMatchesRegistry(t *testing.T) {
	if len(ruleGates) != len(ruleGateDeclarations) {
		t.Fatalf("ruleGates has %d entries, want %d", len(ruleGates), len(ruleGateDeclarations))
	}
	for _, id := range gatedRuleIDs() {
		want := ruleGateDeclarations[id]
		rule := findRuleByID(id)
		if rule == nil {
			t.Fatalf("rule %q is missing from Rules", id)
		}
		gate, ok := ruleGates[rule.Pattern]
		if !ok {
			t.Fatalf("rule %q Pattern is missing from ruleGates", id)
		}
		if gate.id != id {
			t.Errorf("gate id = %q, want %q", gate.id, id)
		}
		if !slices.Equal(gate.requiredLiterals, want.literals) {
			t.Errorf("rule %q requiredLiterals = %v, want %v", id, gate.requiredLiterals, want.literals)
		}
		if !slices.Equal(gate.requiredClasses, want.classes) {
			t.Errorf("rule %q requiredClasses = %v, want %v", id, gate.requiredClasses, want.classes)
		}
		if gate.minMatchBytes != want.minBytes {
			t.Errorf("rule %q minMatchBytes = %d, want %d", id, gate.minMatchBytes, want.minBytes)
		}
		if gate.foldCase != want.foldCase {
			t.Errorf("rule %q foldCase = %v, want %v", id, gate.foldCase, want.foldCase)
		}
	}
}

func TestRuleGateByteSetFixtures(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	for _, fixture := range fixtures.ByteSets {
		t.Run(fixture.Name, func(t *testing.T) {
			set := fixture.byteSet()
			if got := set.empty(); got != fixture.Empty {
				t.Errorf("empty() = %v, want %v", got, fixture.Empty)
			}
			for _, member := range fixture.Includes {
				if !set.contains(member[0]) {
					t.Errorf("contains(%q) = false, want true", member)
				}
			}
			for _, member := range fixture.Excludes {
				if set.contains(member[0]) {
					t.Errorf("contains(%q) = true, want false", member)
				}
			}
		})
	}
}

func TestRuleGateAdmissionFixtures(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	for _, fixture := range fixtures.AdmissionCases {
		t.Run(fixture.Name, func(t *testing.T) {
			if got := admits(fixture.Gate.ruleGate(), fixture.Input); got != fixture.Want {
				t.Errorf("admits(%q) = %v, want %v", fixture.Input, got, fixture.Want)
			}
		})
	}
}

func TestRuleGateRuleAdmissionFixtures(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	for _, fixture := range fixtures.RuleAdmissionCases {
		t.Run(fixture.Name, func(t *testing.T) {
			rule := findRuleByID(fixture.RuleID)
			if rule == nil {
				t.Fatalf("rule %q is missing from Rules", fixture.RuleID)
			}
			gate, gated := ruleGates[rule.Pattern]
			if !gated {
				t.Fatalf("rule %q Pattern is missing from ruleGates", fixture.RuleID)
			}
			if got := admits(gate, fixture.Input); got != fixture.Want {
				t.Errorf("admits(%q, %q) = %v, want %v", fixture.RuleID, fixture.Input, got, fixture.Want)
			}
		})
	}
}

func TestRuleGateValidationFixtures(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	originalGates := ruleGates
	t.Cleanup(func() { ruleGates = originalGates })

	for _, fixture := range fixtures.ValidationCases {
		t.Run(fixture.Name, func(t *testing.T) {
			ruleGates = map[*regexp.Regexp]ruleGate{privateKeyBlockPattern: fixture.Gate.ruleGate()}
			err := validateRuleGates(nil)
			if fixture.WantError == "" {
				if err != nil {
					t.Fatalf("validateRuleGates() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateRuleGates() = nil, want an error containing %q", fixture.WantError)
			}
			if !strings.Contains(err.Error(), fixture.WantError) {
				t.Fatalf("validateRuleGates() error = %q, want it to contain %q", err, fixture.WantError)
			}
		})
	}
}

// TestRuleGateClassWitnesses runs the reviewed class witnesses. Each row names a
// rule, one declared class, and an input that satisfies the pattern except for
// that class: the pattern must not match it, and admits must reject it.
func TestRuleGateClassWitnesses(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	for _, witness := range fixtures.ClassWitnesses {
		t.Run(witness.Name, func(t *testing.T) {
			rule := findRuleByID(witness.RuleID)
			if rule == nil {
				t.Fatalf("rule %q is missing from Rules", witness.RuleID)
			}
			gate, gated := ruleGates[rule.Pattern]
			if !gated {
				t.Fatalf("rule %q Pattern is missing from ruleGates", witness.RuleID)
			}
			class := witness.Class.byteSet()
			if !slices.Contains(gate.requiredClasses, class) {
				t.Fatalf("rule %q gate declares no witness class %v", witness.RuleID, class)
			}
			assertClassWitness(t, rule.Pattern, gate, witness.Input)
		})
	}
}

// TestRuleGateEveryDeclaredClassHasWitness enforces that every declared class
// of every gated rule has at least one class-free witness row. A deleted row or
// a class added without its witness fails the build.
func TestRuleGateEveryDeclaredClassHasWitness(t *testing.T) {
	fixtures := mustLoadRuleGateFixtures(t)
	witnessed := make(map[string]map[byteSet]bool)
	for _, witness := range fixtures.ClassWitnesses {
		if witnessed[witness.RuleID] == nil {
			witnessed[witness.RuleID] = make(map[byteSet]bool)
		}
		witnessed[witness.RuleID][witness.Class.byteSet()] = true
	}
	for _, id := range gatedRuleIDs() {
		rule := findRuleByID(id)
		if rule == nil {
			t.Fatalf("rule %q is missing from Rules", id)
		}
		gate, gated := ruleGates[rule.Pattern]
		if !gated {
			t.Fatalf("rule %q Pattern is missing from ruleGates", id)
		}
		for _, class := range gate.requiredClasses {
			if !witnessed[id][class] {
				t.Errorf("rule %q declares class %v with no class-free witness row in %s", id, class, ruleGateFixturePath)
			}
		}
	}
}

// classWitnessFailures reports every class-witness violation on input. If the
// pattern matches the witness, the class is over-declared; if admits accepts
// it, the class gate is not enforced.
func classWitnessFailures(pattern *regexp.Regexp, gate ruleGate, input string) []string {
	var failures []string
	if pattern.MatchString(input) {
		failures = append(failures, fmt.Sprintf("pattern matches class witness %q, so the declared class is over-declared", input))
	}
	if admits(gate, input) {
		failures = append(failures, fmt.Sprintf("admits(%q) = true on class witness, so the class gate is not enforced", input))
	}
	return failures
}

func assertClassWitness(t *testing.T, pattern *regexp.Regexp, gate ruleGate, input string) {
	t.Helper()
	for _, failure := range classWitnessFailures(pattern, gate, input) {
		t.Error(failure)
	}
}

// TestRuleGateClassWitnessHarness proves both class-witness checks with
// synthetic gates, including negative proofs that a matching witness and an
// admitted witness are reported so neither check can be deleted unnoticed.
func TestRuleGateClassWitnessHarness(t *testing.T) {
	pattern := regexp.MustCompile(`^[0-9]@$`)
	gate := ruleGate{
		id:              "synthetic_email_body",
		requiredClasses: []byteSet{newByteSet('@')},
		minMatchBytes:   1,
	}
	assertClassWitness(t, pattern, gate, "5")

	patternMatchingGate := ruleGate{
		id:              "synthetic_matching_witness",
		requiredClasses: []byteSet{newByteSet('#')},
		minMatchBytes:   1,
	}
	failures := classWitnessFailures(pattern, patternMatchingGate, "5@")
	if len(failures) != 1 || !strings.Contains(failures[0], "pattern matches class witness") {
		t.Fatalf("classWitnessFailures(matching witness) = %v, want the pattern-match violation", failures)
	}

	admittedGate := ruleGate{
		id:              "synthetic_admitted_witness",
		requiredClasses: []byteSet{newByteRange('0', '9')},
		minMatchBytes:   1,
	}
	failures = classWitnessFailures(pattern, admittedGate, "5")
	if len(failures) != 1 || !strings.Contains(failures[0], "class gate is not enforced") {
		t.Fatalf("classWitnessFailures(admitted witness) = %v, want the admission violation", failures)
	}
}

// TestValidateRuleGatesRejectsMismatchedGateID proves a pattern registered under
// another rule's gate id is refused with both ids named.
func TestValidateRuleGatesRejectsMismatchedGateID(t *testing.T) {
	originalGates := ruleGates
	t.Cleanup(func() { ruleGates = originalGates })
	ruleGates = map[*regexp.Regexp]ruleGate{
		privateKeyBlockPattern: {id: "other_rule", requiredLiterals: []string{"PRIVATE KEY"}},
	}
	err := validateRuleGates([]Rule{{ID: "private_key_block", Pattern: privateKeyBlockPattern}})
	if err == nil {
		t.Fatal("validateRuleGates() = nil, want a gate-id mismatch error")
	}
	for _, want := range []string{"other_rule", "private_key_block"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validateRuleGates() error = %q, want it to name %q", err, want)
		}
	}
}

// TestByteSetHighByteRange pins that byte-range members above 0x7F are byte
// values (UTF-8 continuation bytes), not runes.
func TestByteSetHighByteRange(t *testing.T) {
	high := newByteRange(0x80, 0xFF)
	if !high.contains(0x80) || !high.contains(0xFF) {
		t.Fatal("newByteRange(0x80, 0xFF) must admit its bounds")
	}
	if high.contains(0x7F) {
		t.Fatal("newByteRange(0x80, 0xFF) must exclude 0x7F")
	}
}

func TestRuleGateAdmitsEveryFlaggedFixtureAndProducesMatches(t *testing.T) {
	fixtures := mustLoadRuleFixtures(t)
	r := mustNewRedactor(t, Standard, nil)
	for _, family := range fixtures.Rules {
		if _, gated := ruleGateDeclarations[family.RuleID]; !gated {
			continue
		}
		rule := findRuleByID(family.RuleID)
		if rule == nil {
			t.Fatalf("rule %q is missing from Rules", family.RuleID)
		}
		gate := ruleGates[rule.Pattern]
		for _, fixture := range family.Cases {
			if !fixture.ShouldFlag {
				continue
			}
			if !admits(gate, fixture.Input) {
				t.Errorf("admits(%q, %q) = false, want true", rule.ID, fixture.Input)
			}
			matches := r.Detect(fixture.Input)
			if !slices.ContainsFunc(matches, func(m Match) bool { return m.Rule == rule.ID }) {
				t.Errorf("DefaultRedactor.Detect(%q) missed expected rule %q", fixture.Input, rule.ID)
			}
		}
	}
}

func TestRuleGateAdmitsEveryDetectTruePositiveEndToEnd(t *testing.T) {
	cases, err := LoadFalsePositiveFixtures()
	if err != nil {
		t.Fatalf("LoadFalsePositiveFixtures: %v", err)
	}
	originalGates := ruleGates
	t.Cleanup(func() { ruleGates = originalGates })

	ruleGates = originalGates
	gated := mustNewRedactor(t, Standard, nil)
	ruleGates = map[*regexp.Regexp]ruleGate{}
	ungated := mustNewRedactor(t, Standard, nil)

	for _, fixture := range cases {
		if _, gatedID := ruleGateDeclarations[fixture.Rule]; !gatedID {
			continue
		}
		rule := findRuleByID(fixture.Rule)
		if rule == nil {
			t.Fatalf("rule %q is missing from Rules", fixture.Rule)
		}
		gate := originalGates[rule.Pattern]
		ruleGates = originalGates
		gotMatches := gated.Detect(fixture.Input)
		gotOut, gotErr := gated.(*DefaultRedactor).RedactTextChecked(fixture.Input)

		ruleGates = map[*regexp.Regexp]ruleGate{}
		wantMatches := ungated.Detect(fixture.Input)
		wantOut, wantErr := ungated.(*DefaultRedactor).RedactTextChecked(fixture.Input)

		if !slices.Equal(gotMatches, wantMatches) {
			t.Errorf("Detect mismatch on FP fixture %q:\nwith gates:    %v\nwithout gates: %v", fixture.Input, gotMatches, wantMatches)
		}
		if (gotErr != nil) != (wantErr != nil) || gotOut != wantOut {
			t.Errorf("RedactTextChecked mismatch on FP fixture %q:\nwith gates:    (%q, %v)\nwithout gates: (%q, %v)", fixture.Input, gotOut, gotErr, wantOut, wantErr)
		}
		if fixture.Expect == "match" {
			if !admits(gate, fixture.Input) {
				t.Errorf("admits(%q, %q) = false on positive FP fixture", rule.ID, fixture.Input)
			}
			if !slices.ContainsFunc(gotMatches, func(m Match) bool { return m.Rule == rule.ID }) {
				t.Errorf("Detect missed %q on true-positive fixture %q", rule.ID, fixture.Input)
			}
		}
	}
}

// TestRuleGateSkipsEngineScanWhenRejected proves detectWithRulesChecked skips
// invoking the compiled engine when admits rejects an input (both missing
// literals and values shorter than minMatchBytes), under both go-re2 and stdlib regexp.
func TestRuleGateSkipsEngineScanWhenRejected(t *testing.T) {
	cleanInput := strings.Repeat("z", 64)
	fixtures := mustLoadRuleFixtures(t)
	var shortSlackPrefix string
	for _, family := range fixtures.Rules {
		if family.RuleID == "slack_token" {
			for _, c := range family.Cases {
				if c.Name == "minimum_body" {
					shortSlackPrefix = c.Input[:3] // contains literal "xox" but shorter than 8B
				}
			}
		}
	}
	if len(shortSlackPrefix) == 0 {
		t.Fatal("missing slack_token minimum_body fixture")
	}
	for _, tc := range []struct {
		name string
		base engine
	}{
		{name: "go_re2", base: goRE2Engine{}},
		{name: "go_regexp", base: goRegexpEngine{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := newRedactorWithEngine(routingAdapter{base: tc.base}, Standard, nil, XDGPaths{})
			if err != nil {
				t.Fatal(err)
			}
			if matches := r.Detect(cleanInput); len(matches) != 0 {
				t.Fatalf("Detect(cleanInput) = %v, want no matches", matches)
			}
			for _, id := range gatedRuleIDs() {
				rule := findRuleByID(id)
				compiledPattern := r.(*DefaultRedactor).patterns[rule.Pattern].(*routingSpyPattern)
				if compiledPattern.scans != 0 {
					t.Errorf("%s: gated rule %q invoked engine %d times on rejected input, want 0", tc.name, id, compiledPattern.scans)
				}
			}
			ungatedRule := findRuleByID("anthropic_key")
			if ungatedSpy := r.(*DefaultRedactor).patterns[ungatedRule.Pattern].(*routingSpyPattern); ungatedSpy.scans != 1 {
				t.Errorf("%s: ungated control rule %q scans = %d, want 1", tc.name, ungatedRule.ID, ungatedSpy.scans)
			}
			// Verify minMatchBytes also skips engine even when required literal is present.
			if matches := r.Detect(shortSlackPrefix); len(matches) != 0 {
				t.Fatalf("Detect(shortSlackPrefix) = %v, want no matches", matches)
			}
			slackRule := findRuleByID("slack_token")
			if slackSpy := r.(*DefaultRedactor).patterns[slackRule.Pattern].(*routingSpyPattern); slackSpy.scans != 0 {
				t.Errorf("%s: slack_token scans = %d on %d-byte literal input, want 0", tc.name, slackSpy.scans, len(shortSlackPrefix))
			}
		})
	}
}

type routingAdapter struct {
	base engine
}

func (a routingAdapter) Identity() engineName { return a.base.Identity() }

func (a routingAdapter) Compile(pattern string) (compiled, error) {
	p, err := a.base.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return &routingSpyPattern{compiled: p}, nil
}

// TestRuleGateMinMatchBytesBoundary asserts that every gated rule has a real
// fixture match whose byte length hits its declared MinMatchBytes floor, and
// that truncating one byte below that floor fails both admits and matching.
func TestRuleGateMinMatchBytesBoundary(t *testing.T) {
	fixtures := mustLoadRuleFixtures(t)
	byRule := make(map[string][]ruleFixtureCase, len(fixtures.Rules))
	for _, family := range fixtures.Rules {
		byRule[family.RuleID] = family.Cases
	}
	for _, id := range gatedRuleIDs() {
		rule := findRuleByID(id)
		gate := ruleGates[rule.Pattern]

		var shortestMatch string
		for _, c := range byRule[id] {
			if !c.ShouldFlag {
				continue
			}
			for _, m := range rule.Pattern.FindAllString(c.Input, -1) {
				if shortestMatch == "" || len(m) < len(shortestMatch) {
					shortestMatch = m
				}
			}
		}
		if shortestMatch == "" {
			t.Fatalf("rule %q produced zero matches across flagged fixtures", id)
		}
		if len(shortestMatch) != gate.minMatchBytes {
			t.Errorf("rule %q shortest fixture match %q is %d bytes, want declared floor %d", id, shortestMatch, len(shortestMatch), gate.minMatchBytes)
		}
		below := shortestMatch[:len(shortestMatch)-1]
		if admits(gate, below) {
			t.Errorf("admits(%q, %q) = true at %d bytes (1 below floor), want false", id, below, len(below))
		}
		if rule.Pattern.MatchString(below) {
			t.Errorf("rule %q unexpectedly matched truncated input %q", id, below)
		}
	}
}

// TestRuleGateDeclaredBoundsAppearInEveryMatch verifies against actual matched
// spans (FindAllString), not full surrounding fixture strings. A gate may carry
// literals, classes, or only a minimum length; whichever bounds it declares must
// hold for every match.
func TestRuleGateDeclaredBoundsAppearInEveryMatch(t *testing.T) {
	fixtures := mustLoadRuleFixtures(t)
	for _, family := range fixtures.Rules {
		rule := findRuleByID(family.RuleID)
		if rule == nil {
			continue
		}
		gate, gated := ruleGates[rule.Pattern]
		if !gated {
			continue
		}
		for _, fixture := range family.Cases {
			if !fixture.ShouldFlag {
				continue
			}
			assertFlaggedInputBounds(t, rule.ID, gate, fixture.Name, fixture.Input)
		}
	}
	project, err := loadProjectRuleFixtures()
	if err != nil {
		t.Fatalf("loadProjectRuleFixtures: %v", err)
	}
	for _, family := range project.Rules {
		rule := findRuleByID(family.RuleID)
		if rule == nil {
			continue
		}
		gate, gated := ruleGates[rule.Pattern]
		if !gated {
			continue
		}
		for _, fixture := range family.Cases {
			if !fixture.ShouldMatch {
				continue
			}
			assertFlaggedInputBounds(t, rule.ID, gate, fixture.Name, fixture.Input)
		}
	}
}

func assertFlaggedInputBounds(t *testing.T, ruleID string, gate ruleGate, fixtureName, input string) {
	t.Helper()
	rule := findRuleByID(ruleID)
	if rule == nil {
		t.Fatalf("rule %q is missing from Rules", ruleID)
	}
	matches := rule.Pattern.FindAllString(input, -1)
	if len(matches) == 0 {
		t.Errorf("rule %q flagged %q in fixture %q but FindAllString returned no matches", rule.ID, input, fixtureName)
		return
	}
	for _, matched := range matches {
		assertDeclaredBoundsInMatch(t, rule.ID, gate, matched)
	}
}

// assertDeclaredBoundsInMatch checks one matched span against a gate's declared
// bounds. The literal assertion applies only when the gate declares literals, so
// a class-only or length-only gate is not failed for lacking one.
func assertDeclaredBoundsInMatch(t *testing.T, ruleID string, gate ruleGate, matched string) {
	t.Helper()
	if len(gate.requiredLiterals) == 0 && len(gate.requiredClasses) == 0 && gate.minMatchBytes <= 0 {
		t.Fatalf("rule %q gate declares no literal, class, or minimum length", ruleID)
	}
	if len(matched) < gate.minMatchBytes {
		t.Errorf("rule %q match %q length = %d, below minMatchBytes %d", ruleID, matched, len(matched), gate.minMatchBytes)
	}
	if len(gate.requiredLiterals) > 0 {
		hasLiteral := false
		for _, literal := range gate.requiredLiterals {
			if containsLiteral(matched, literal, gate.foldCase) {
				hasLiteral = true
				break
			}
		}
		if !hasLiteral {
			t.Errorf("rule %q match %q holds none of declared literals %v", ruleID, matched, gate.requiredLiterals)
		}
	}
	for _, class := range gate.requiredClasses {
		if !containsClassByte(matched, class) {
			t.Errorf("rule %q match %q holds no member byte of declared class %v", ruleID, matched, class)
		}
	}
	if !admits(gate, matched) {
		t.Errorf("admits(%q, %q) = false on an actual regex match", ruleID, matched)
	}
}

// TestRuleGateDeclaredBoundsAllowClassOnlyGate exercises the literal skip in
// assertDeclaredBoundsInMatch with a synthetic class-only gate.
func TestRuleGateDeclaredBoundsAllowClassOnlyGate(t *testing.T) {
	gate := ruleGate{
		id:              "synthetic_class_only",
		requiredClasses: []byteSet{newByteSet('@')},
		minMatchBytes:   3,
	}
	assertDeclaredBoundsInMatch(t, gate.id, gate, "a@b")
}

// TestRuleGateCaseInsensitiveAndUnicodeFold covers both ASCII case folding and
// Unicode simple case folding equivalents (U+212A Kelvin sign -> 'k', U+017F
// long s -> 's') used by RE2 and stdlib (?i).
func TestRuleGateCaseInsensitiveAndUnicodeFold(t *testing.T) {
	fixtures := mustLoadRuleFixtures(t)
	var slackTokenInput, webhookUpperInput, webhookUnicodeInput string
	for _, family := range fixtures.Rules {
		for _, c := range family.Cases {
			switch {
			case family.RuleID == "slack_token" && c.Name == "user_token_case_insensitive":
				slackTokenInput = c.Input
			case family.RuleID == "slack_webhook_url" && c.Name == "uppercase_scheme_and_host":
				webhookUpperInput = c.Input
			case family.RuleID == "slack_webhook_url" && c.Name == "unicode_fold_kelvin_and_long_s":
				webhookUnicodeInput = c.Input
			}
		}
	}
	slackGate := ruleGates[findRuleByID("slack_token").Pattern]
	webhookGate := ruleGates[findRuleByID("slack_webhook_url").Pattern]
	if !slackGate.foldCase || !webhookGate.foldCase {
		t.Fatal("case-insensitive gated rules must declare foldCase: true explicitly")
	}
	if !admits(slackGate, slackTokenInput) {
		t.Errorf("slack_token gate rejected uppercase input %q", slackTokenInput)
	}
	if !admits(webhookGate, webhookUpperInput) {
		t.Errorf("slack_webhook_url gate rejected uppercase input %q", webhookUpperInput)
	}
	if !admits(webhookGate, webhookUnicodeInput) {
		t.Errorf("slack_webhook_url gate rejected Unicode-folded input %q", webhookUnicodeInput)
	}

	// Verify both engines agree on the Unicode-folded webhook URL.
	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		compiled, err := e.Compile(slackWebhookURLPattern.String())
		if err != nil {
			t.Fatal(err)
		}
		if len(compiled.FindAllStringIndex(webhookUnicodeInput, -1)) != 1 {
			t.Errorf("%s did not match Unicode-folded webhook %q", e.Identity(), webhookUnicodeInput)
		}
	}
}

func TestRuleGateLeadingLiteral(t *testing.T) {
	for _, id := range gatedRuleIDs() {
		rule := findRuleByID(id)
		prefix, _ := rule.Pattern.LiteralPrefix()
		want, rewritten := leadingLiteralPrefixes[id]
		if rewritten {
			if prefix != want {
				t.Errorf("rule %q LiteralPrefix = %q, want %q", id, prefix, want)
			}
			continue
		}
		reason, documented := gatedRulesWithoutLeadingLiteral[id]
		if !documented {
			t.Errorf("rule %q has no leading literal and no documented exception", id)
			continue
		}
		if prefix != "" {
			t.Errorf("rule %q now extracts prefix %q; update exception %q", id, prefix, reason)
		}
	}
}

// TestRuleGatePatternRewriteIsSpanIdentical verifies the 3 rewritten patterns
// produce identical match spans to the pre-rewrite expressions under both
// go-re2 and stdlib regexp across the full rule + FP corpus.
func TestRuleGatePatternRewriteIsSpanIdentical(t *testing.T) {
	previous := map[string]string{
		"github_pat":     `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}`,
		"aws_access_key": `(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`,
		"gitlab_pat":     `(?:glpat|gldt|glft|glsoat|glrt)-[A-Za-z0-9_\-]{20,50}(?:[^A-Za-z0-9_]|$)`,
	}

	corpus := gateCorpus(t)
	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		for id, expr := range previous {
			before, err := e.Compile(expr)
			if err != nil {
				t.Fatal(err)
			}
			after, err := e.Compile(findRuleByID(id).Pattern.String())
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range corpus {
				beforeSpans := before.FindAllStringIndex(input, -1)
				afterSpans := after.FindAllStringIndex(input, -1)
				if !slices.EqualFunc(beforeSpans, afterSpans, func(a, b []int) bool {
					return a[0] == b[0] && a[1] == b[1]
				}) {
					t.Errorf("%s rule %q span set changed on %q: before=%v after=%v", e.Identity(), id, input, beforeSpans, afterSpans)
				}
			}
		}
	}
}

// TestRuleGateProductionDifferentialParity verifies production DefaultRedactor
// Detect and RedactTextChecked outputs stay identical with ruleGates enabled vs
// bypassed across both go-re2 and goRegexpEngine.
func TestRuleGateProductionDifferentialParity(t *testing.T) {
	corpus := gateCorpus(t)
	originalGates := ruleGates
	t.Cleanup(func() { ruleGates = originalGates })

	for _, e := range []engine{goRE2Engine{}, goRegexpEngine{}} {
		t.Run(string(e.Identity()), func(t *testing.T) {
			ruleGates = originalGates
			gatedRedactor, err := newRedactorWithEngine(e, Standard, nil, XDGPaths{})
			if err != nil {
				t.Fatal(err)
			}
			ruleGates = map[*regexp.Regexp]ruleGate{}
			ungatedRedactor, err := newRedactorWithEngine(e, Standard, nil, XDGPaths{})
			if err != nil {
				t.Fatal(err)
			}

			for _, input := range corpus {
				ruleGates = originalGates
				gotMatches := gatedRedactor.Detect(input)
				gotOut, gotErr := gatedRedactor.(*DefaultRedactor).RedactTextChecked(input)

				ruleGates = map[*regexp.Regexp]ruleGate{}
				wantMatches := ungatedRedactor.Detect(input)
				wantOut, wantErr := ungatedRedactor.(*DefaultRedactor).RedactTextChecked(input)

				if !slices.Equal(gotMatches, wantMatches) {
					t.Fatalf("Detect mismatch on %q:\nwith gates:    %v\nwithout gates: %v", input, gotMatches, wantMatches)
				}
				if (gotErr != nil) != (wantErr != nil) || gotOut != wantOut {
					t.Fatalf("RedactTextChecked mismatch on %q:\nwith gates:    (%q, %v)\nwithout gates: (%q, %v)", input, gotOut, gotErr, wantOut, wantErr)
				}
			}
		})
	}
}

func gateCorpus(t *testing.T) []string {
	t.Helper()
	var corpus []string
	for _, family := range mustLoadRuleFixtures(t).Rules {
		for _, fixture := range family.Cases {
			corpus = append(corpus, fixture.Input)
		}
	}
	project, err := loadProjectRuleFixtures()
	if err != nil {
		t.Fatalf("loadProjectRuleFixtures: %v", err)
	}
	for _, family := range project.Rules {
		for _, fixture := range family.Cases {
			corpus = append(corpus, fixture.Input)
		}
	}
	cases, err := LoadFalsePositiveFixtures()
	if err != nil {
		t.Fatalf("LoadFalsePositiveFixtures: %v", err)
	}
	for _, fixture := range cases {
		corpus = append(corpus, fixture.Input)
	}
	return corpus
}
