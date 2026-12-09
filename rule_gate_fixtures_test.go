package redact

import (
	"bytes"
	_ "embed"
	"fmt"
	"testing"

	"gopkg.in/yaml.v3"
)

const ruleGateFixturePath = "testdata/rule_gate.yaml"

//go:embed testdata/rule_gate.yaml
var ruleGateFixtureData []byte

// byteRangeFixture names the inclusive bounds of a byte range. Each bound is a
// single-character string so the fixture can state the exact byte.
type byteRangeFixture struct {
	First string `yaml:"first"`
	Last  string `yaml:"last"`
}

type byteSetSpec struct {
	Members string             `yaml:"members"`
	Ranges  []byteRangeFixture `yaml:"ranges"`
}

func (s byteSetSpec) byteSet() byteSet {
	set := newByteSet([]byte(s.Members)...)
	for _, span := range s.Ranges {
		set = unionByteSets(set, newByteRange(span.First[0], span.Last[0]))
	}
	return set
}

// unionByteSets returns the union of sets. The production byteSet API stays at
// the four declared helpers; fixture rows combine a member list with ranges.
func unionByteSets(sets ...byteSet) byteSet {
	var union byteSet
	for _, set := range sets {
		for i := range union {
			union[i] |= set[i]
		}
	}
	return union
}

type byteSetFixture struct {
	Name        string `yaml:"name"`
	byteSetSpec `yaml:",inline"`
	Includes    []string `yaml:"includes"`
	Excludes    []string `yaml:"excludes"`
	Empty       bool     `yaml:"empty"`
}

type ruleGateFixtureGate struct {
	ID       string        `yaml:"id"`
	Literals []string      `yaml:"literals"`
	Classes  []byteSetSpec `yaml:"classes"`
	MinBytes int           `yaml:"minBytes"`
	FoldCase bool          `yaml:"foldCase"`
}

func (g ruleGateFixtureGate) ruleGate() ruleGate {
	gate := ruleGate{
		id:               g.ID,
		requiredLiterals: g.Literals,
		minMatchBytes:    g.MinBytes,
		foldCase:         g.FoldCase,
	}
	for _, class := range g.Classes {
		gate.requiredClasses = append(gate.requiredClasses, class.byteSet())
	}
	return gate
}

type ruleGateAdmissionFixture struct {
	Name  string              `yaml:"name"`
	Gate  ruleGateFixtureGate `yaml:"gate"`
	Input string              `yaml:"input"`
	Want  bool                `yaml:"want"`
}

type ruleGateValidationFixture struct {
	Name      string              `yaml:"name"`
	Gate      ruleGateFixtureGate `yaml:"gate"`
	WantError string              `yaml:"wantError"`
}

type ruleGateFixtures struct {
	ByteSets        []byteSetFixture            `yaml:"byteSets"`
	AdmissionCases  []ruleGateAdmissionFixture  `yaml:"admissionCases"`
	ValidationCases []ruleGateValidationFixture `yaml:"validationCases"`
}

var expectedRuleGateByteSetNames = []string{
	"zero_value_is_empty",
	"single_member",
	"digit_range",
	"letter_range_boundaries",
	"reversed_range_is_empty",
	"range_and_members_union",
}

var expectedRuleGateAdmissionNames = []string{
	"class_admits_member",
	"class_rejects_non_member",
	"digit_class_admits_single_digit",
	"digit_class_rejects_no_digit",
	"ip_class_rejects_digit_without_dot",
	"ip_class_admits_digit_and_dot",
	"empty_class_rejects_every_value",
	"length_rejects_short_value_before_classes",
	"literal_disjunction_admits_one_member",
	"literal_disjunction_rejects_none",
	"case_fold_admits_uppercase_literal",
	"case_sensitive_rejects_uppercase_literal",
	"literals_still_required_after_classes",
	"classes_and_literals_admit_together",
	"empty_selector_admits_after_length",
}

var expectedRuleGateValidationNames = []string{
	"empty_gate",
	"empty_class",
	"class_only_gate_is_valid",
}

func mustLoadRuleGateFixtures(t *testing.T) ruleGateFixtures {
	t.Helper()
	var fixtures ruleGateFixtures
	decoder := yaml.NewDecoder(bytes.NewReader(ruleGateFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixtures); err != nil {
		t.Fatalf("parse %s: %v; fix the YAML syntax", ruleGateFixturePath, err)
	}
	if err := validateRuleGateFixtures(fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func validateRuleGateFixtures(fixtures ruleGateFixtures) error {
	families := []struct {
		name     string
		manifest []string
		rows     []string
	}{
		{"byteSets", expectedRuleGateByteSetNames, fixtureNames(fixtures.ByteSets, func(row byteSetFixture) string { return row.Name })},
		{"admissionCases", expectedRuleGateAdmissionNames, fixtureNames(fixtures.AdmissionCases, func(row ruleGateAdmissionFixture) string { return row.Name })},
		{"validationCases", expectedRuleGateValidationNames, fixtureNames(fixtures.ValidationCases, func(row ruleGateValidationFixture) string { return row.Name })},
	}
	seen := make(map[string]struct{})
	for _, family := range families {
		if err := requireFixtureNames(ruleGateFixturePath, family.name, family.manifest, family.rows); err != nil {
			return err
		}
		for _, name := range family.rows {
			if name == "" {
				return fmt.Errorf("%s contains a %s row with an empty name; give every row a stable descriptive name", ruleGateFixturePath, family.name)
			}
			identity := family.name + "/" + name
			if _, duplicate := seen[identity]; duplicate {
				return fmt.Errorf("%s contains duplicate row %q; rename one row", ruleGateFixturePath, identity)
			}
			seen[identity] = struct{}{}
		}
	}
	for _, row := range fixtures.ByteSets {
		if err := row.byteSetSpec.validate("byteSets", row.Name); err != nil {
			return err
		}
		for _, member := range row.Includes {
			if len(member) != 1 {
				return fmt.Errorf("%s byteSet %q include %q must be exactly one byte", ruleGateFixturePath, row.Name, member)
			}
		}
		for _, member := range row.Excludes {
			if len(member) != 1 {
				return fmt.Errorf("%s byteSet %q exclude %q must be exactly one byte", ruleGateFixturePath, row.Name, member)
			}
		}
	}
	for _, row := range fixtures.AdmissionCases {
		if err := row.Gate.validate("admissionCases", row.Name); err != nil {
			return err
		}
	}
	for _, row := range fixtures.ValidationCases {
		if err := row.Gate.validate("validationCases", row.Name); err != nil {
			return err
		}
	}
	return nil
}

func (s byteSetSpec) validate(family, name string) error {
	for _, span := range s.Ranges {
		if len(span.First) != 1 || len(span.Last) != 1 {
			return fmt.Errorf("%s %s %q range %q-%q must name one byte at each bound; write a single-character string", ruleGateFixturePath, family, name, span.First, span.Last)
		}
	}
	return nil
}

func (g ruleGateFixtureGate) validate(family, name string) error {
	for i, class := range g.Classes {
		if err := class.validate(family, fmt.Sprintf("%s class %d", name, i)); err != nil {
			return err
		}
	}
	return nil
}
