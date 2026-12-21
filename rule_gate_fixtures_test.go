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
		set = set.union(newByteRange(span.First[0], span.Last[0]))
	}
	return set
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

// ruleGateClassWitnessFixture names one over-declaration witness: an input that
// satisfies the rule's pattern except for the declared class. The pattern must
// not match it and admits must reject it.
type ruleGateClassWitnessFixture struct {
	Name   string      `yaml:"name"`
	RuleID string      `yaml:"ruleId"`
	Class  byteSetSpec `yaml:"class"`
	Input  string      `yaml:"input"`
}

type ruleGateRuleAdmissionFixture struct {
	Name   string `yaml:"name"`
	RuleID string `yaml:"ruleId"`
	Input  string `yaml:"input"`
	Want   bool   `yaml:"want"`
}

type ruleGateFixtures struct {
	ByteSets           []byteSetFixture               `yaml:"byteSets"`
	AdmissionCases     []ruleGateAdmissionFixture     `yaml:"admissionCases"`
	ValidationCases    []ruleGateValidationFixture    `yaml:"validationCases"`
	ClassWitnesses     []ruleGateClassWitnessFixture  `yaml:"classWitnesses"`
	RuleAdmissionCases []ruleGateRuleAdmissionFixture `yaml:"ruleAdmissionCases"`
}

var expectedRuleGateByteSetNames = []string{
	"zero_value_is_empty",
	"nul_only_member",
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
	"digit_class_rejects_full_width_digit",
	"ip_class_rejects_digit_without_dot",
	"ip_class_admits_digit_and_dot",
	"empty_class_rejects_every_value",
	"length_conjoined_with_class_rejects_short_value",
	"literal_disjunction_admits_one_member",
	"literal_disjunction_rejects_none",
	"case_fold_admits_uppercase_literal",
	"case_sensitive_rejects_uppercase_literal",
	"class_conjoined_with_literal_rejects_missing_literal",
	"classes_and_literals_admit_together",
	"empty_selector_admits_after_length",
	"empty_input_rejects_class",
	"fold_case_class_admits_kelvin_sign",
}

var expectedRuleGateValidationNames = []string{
	"empty_gate",
	"empty_class",
	"empty_literal",
	"class_without_length",
	"fold_case_unpaired_letter",
	"fold_case_kelvin_sign_uncovered",
	"fold_case_long_s_uncovered",
	"fold_case_full_orbit_is_valid",
	"class_only_gate_is_valid",
}

// expectedRuleGateClassWitnessNames lists every reviewed class-free witness.
// One row exists for each declared class of each gated rule, and a witness row
// may not be added without listing its name here.
var expectedRuleGateClassWitnessNames = []string{
	"phone_us_digit_class",
	"ssn_digit_class",
	"credit_card_digit_class",
	"ip_address_digit_class",
}

var expectedRuleGateRuleAdmissionNames = []string{
	"slug_admits_single_dash_home",
	"slug_admits_single_dash_users",
	"slug_admits_double_dash_home",
	"slug_admits_double_dash_users",
	"slug_rejects_without_marker",
	"slug_rejects_case_mismatch",
	"docker_admits_from",
	"docker_admits_image",
	"docker_admits_minimum_length",
	"docker_rejects_without_literal",
	"docker_rejects_case_mismatch",
	"docker_rejects_below_minimum_length",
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
		{"classWitnesses", expectedRuleGateClassWitnessNames, fixtureNames(fixtures.ClassWitnesses, func(row ruleGateClassWitnessFixture) string { return row.Name })},
		{"ruleAdmissionCases", expectedRuleGateRuleAdmissionNames, fixtureNames(fixtures.RuleAdmissionCases, func(row ruleGateRuleAdmissionFixture) string { return row.Name })},
	}
	seen := make(map[string]struct{})
	for _, family := range families {
		if len(family.manifest) == 0 {
			if len(family.rows) != 0 {
				return fmt.Errorf("%s %s has %d rows but no reviewed name manifest; add every row name to the manifest", ruleGateFixturePath, family.name, len(family.rows))
			}
			continue
		}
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
	for _, row := range fixtures.ClassWitnesses {
		if row.RuleID == "" {
			return fmt.Errorf("%s classWitness %q has no ruleId; name the rule that declares the class", ruleGateFixturePath, row.Name)
		}
		if err := row.Class.validate("classWitnesses", row.Name); err != nil {
			return err
		}
		if row.Class.byteSet().empty() {
			return fmt.Errorf("%s classWitness %q declares an empty class; a witness must name the over-declared class", ruleGateFixturePath, row.Name)
		}
	}
	for _, row := range fixtures.RuleAdmissionCases {
		if row.RuleID == "" {
			return fmt.Errorf("%s ruleAdmissionCase %q has no ruleId; name the gated rule", ruleGateFixturePath, row.Name)
		}
		if row.Input == "" {
			return fmt.Errorf("%s ruleAdmissionCase %q has empty input; supply the value to admit", ruleGateFixturePath, row.Name)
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
