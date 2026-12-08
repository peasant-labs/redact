package redact

import (
	"bytes"
	_ "embed"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const residueScanFixturePath = "testdata/residue_scan.yaml"

//go:embed testdata/residue_scan.yaml
var residueScanFixtureData []byte

// residueScanFixtureDocument groups reviewed fixtures for WithResidue,
// ScanStatus reporting, structured findings, and the report warning limit.
type residueScanFixtureDocument struct {
	RequiredParityIDs []string                   `yaml:"required_parity_ids"`
	Parity            []residueScanParityFixture `yaml:"parity"`
	RequiredLimitIDs  []string                   `yaml:"required_limit_ids"`
	Limit             []residueScanLimitFixture  `yaml:"limit"`
	RequiredStatusIDs []string                   `yaml:"required_status_ids"`
	Status            []residueScanStatusFixture `yaml:"status"`
}

type residueScanParityFixture struct {
	ID          string         `yaml:"id"`
	Why         string         `yaml:"why"`
	Level       RedactionLevel `yaml:"level"`
	Input       string         `yaml:"input"`
	WantResidue bool           `yaml:"want_residue"`
	WantRuleID  string         `yaml:"want_rule_id"`
}

type residueScanLimitFixture struct {
	ID                  string         `yaml:"id"`
	Why                 string         `yaml:"why"`
	Level               RedactionLevel `yaml:"level"`
	Input               string         `yaml:"input"`
	Separator           string         `yaml:"separator"`
	Repeat              int            `yaml:"repeat"`
	Passes              int            `yaml:"passes"`
	RuleID              string         `yaml:"rule_id"`
	WantWarnings        int            `yaml:"want_warnings"`
	WantWarningsDropped int            `yaml:"want_warnings_dropped"`
	WantRuleCount       int            `yaml:"want_rule_count"`
}

type residueScanStatusFixture struct {
	ID                  string            `yaml:"id"`
	Why                 string            `yaml:"why"`
	Level               RedactionLevel    `yaml:"level"`
	ResidueOption       string            `yaml:"residue_option"`
	Operation           string            `yaml:"operation"`
	JSONKey             string            `yaml:"json_key"`
	ChunkBytes          int               `yaml:"chunk_bytes"`
	CeilingBytes        int               `yaml:"ceiling_bytes"`
	Input               string            `yaml:"input"`
	FollowupInput       string            `yaml:"followup_input"`
	PanicValue          string            `yaml:"panic_value"`
	WantStatus          ResidueScanStatus `yaml:"want_status"`
	WantDetectorNil     bool              `yaml:"want_detector_nil"`
	WantRuleID          string            `yaml:"want_rule_id"`
	WantScanCalls       int               `yaml:"want_scan_calls"`
	WantFindings        int               `yaml:"want_findings"`
	WantRuleCount       int               `yaml:"want_rule_count"`
	WantFirstOffset     int               `yaml:"want_first_offset"`
	WantError           bool              `yaml:"want_error"`
	WantTextOutputExact string            `yaml:"want_text_output_exact"`
	WantJSONOutputExact string            `yaml:"want_json_output_exact"`
}

func loadResidueScanFixtures(t *testing.T) residueScanFixtureDocument {
	t.Helper()

	var fixtures residueScanFixtureDocument
	decoder := yaml.NewDecoder(bytes.NewReader(residueScanFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixtures); err != nil {
		t.Fatalf("decode %s: %v", residueScanFixturePath, err)
	}

	if err := requireFixtureNames(
		residueScanFixturePath,
		"required_parity_ids",
		fixtures.RequiredParityIDs,
		fixtureNames(fixtures.Parity, func(row residueScanParityFixture) string { return row.ID }),
	); err != nil {
		t.Fatal(err)
	}
	if err := requireFixtureNames(
		residueScanFixturePath,
		"required_limit_ids",
		fixtures.RequiredLimitIDs,
		fixtureNames(fixtures.Limit, func(row residueScanLimitFixture) string { return row.ID }),
	); err != nil {
		t.Fatal(err)
	}
	if err := requireFixtureNames(
		residueScanFixturePath,
		"required_status_ids",
		fixtures.RequiredStatusIDs,
		fixtureNames(fixtures.Status, func(row residueScanStatusFixture) string { return row.ID }),
	); err != nil {
		t.Fatal(err)
	}

	for _, row := range fixtures.Parity {
		checkFixtureLevel(t, row.ID, row.Level)
		if row.Input == "" || row.Why == "" {
			t.Fatalf("parity fixture %q missing input or why", row.ID)
		}
		if row.WantResidue && row.WantRuleID == "" {
			t.Fatalf("parity fixture %q expects residue without want_rule_id", row.ID)
		}
	}
	for _, row := range fixtures.Limit {
		checkFixtureLevel(t, row.ID, row.Level)
		if row.Input == "" || row.Separator == "" || row.Why == "" || row.RuleID == "" {
			t.Fatalf("limit fixture %q missing required fields", row.ID)
		}
		if row.Repeat < 1 || row.Passes < 1 {
			t.Fatalf("limit fixture %q must repeat and pass at least once", row.ID)
		}
		if row.WantWarnings < 0 || row.WantWarnings > DefaultResidueWarningLimit {
			t.Fatalf("limit fixture %q wants %d warnings outside 0..%d", row.ID, row.WantWarnings, DefaultResidueWarningLimit)
		}
		if row.WantWarningsDropped < 0 || row.WantRuleCount < 0 {
			t.Fatalf("limit fixture %q has negative expectation", row.ID)
		}
	}
	for _, row := range fixtures.Status {
		checkFixtureLevel(t, row.ID, row.Level)
		if row.Input == "" || row.Why == "" {
			t.Fatalf("status fixture %q missing input or why", row.ID)
		}
		if !row.WantStatus.IsValid() {
			t.Fatalf("status fixture %q has invalid want_status %q", row.ID, row.WantStatus)
		}
	}
	return fixtures
}

// countingResidueDetector wraps a constructed ResidueDetector to prove when
// DefaultRedactor invokes Scan while keeping the real engine-compiled detector.
type countingResidueDetector struct {
	inner ResidueDetector
	calls int
}

func (d *countingResidueDetector) Scan(text string) []ResidueWarning {
	d.calls++
	return d.inner.Scan(text)
}

type panickingResidueDetector struct {
	value any
}

func (d panickingResidueDetector) Scan(string) []ResidueWarning {
	panic(d.value)
}

func newResidueScanRedactor(t *testing.T, level RedactionLevel, opts ...Option) *DefaultRedactor {
	t.Helper()
	if level == Maximum && !MaximumAvailable {
		t.Skipf("redact: Maximum level unavailable without cgo; covered at Minimal and Standard")
	}
	r, err := NewRedactor(level, nil, XDGPaths{}, opts...)
	if err != nil {
		t.Fatalf("NewRedactor(%s): %v", level, err)
	}
	return r.(*DefaultRedactor)
}

func TestResidueScan_DefaultOffSkipsScanAndKeepsOutput(t *testing.T) {
	fixtures := loadResidueScanFixtures(t)
	for _, row := range fixtures.Parity {
		t.Run(row.ID, func(t *testing.T) {
			enabled := newResidueScanRedactor(t, row.Level, WithResidue(true))
			if enabled.residueDetector == nil {
				t.Fatal("WithResidue(true) did not construct a residue detector")
			}
			// Preserve the compiled engine-backed detector inside a counting wrapper
			// so real go-re2 patterns run while call counts are observed.
			enabledCounter := &countingResidueDetector{inner: enabled.residueDetector}
			enabled.residueDetector = enabledCounter

			enabledOutput, err := enabled.RedactTextChecked(row.Input)
			if err != nil {
				t.Fatalf("enabled RedactTextChecked error: %v", err)
			}
			if enabledCounter.calls != 1 {
				t.Fatalf("WithResidue(true) scanned residue %d times, want 1", enabledCounter.calls)
			}
			enabledReport := enabled.Report()
			if enabledReport.ScanStatus != ResidueScanRan {
				t.Fatalf("WithResidue(true) ScanStatus = %q, want %q", enabledReport.ScanStatus, ResidueScanRan)
			}
			if row.WantResidue {
				if len(enabledReport.Warnings) == 0 || len(enabledReport.ResidueFindings) == 0 {
					t.Fatalf("WithResidue(true) produced no residue warning/finding for %s", row.ID)
				}
				if enabledReport.ResidueCounts[row.WantRuleID] < 1 {
					t.Fatalf("WithResidue(true) ResidueCounts[%s] = %d, want >= 1", row.WantRuleID, enabledReport.ResidueCounts[row.WantRuleID])
				}
				if enabledReport.ResidueFindings[0].RuleID != row.WantRuleID {
					t.Fatalf("ResidueFindings[0].RuleID = %q, want %q", enabledReport.ResidueFindings[0].RuleID, row.WantRuleID)
				}
			} else if len(enabledReport.Warnings) != 0 || len(enabledReport.ResidueFindings) != 0 {
				t.Fatalf("WithResidue(true) produced unexpected residue hits for %s: %v", row.ID, enabledReport.Warnings)
			}

			for _, mode := range []struct {
				label string
				opts  []Option
			}{
				{label: "default"},
				{label: "explicit_false", opts: []Option{WithResidue(false)}},
			} {
				t.Run(mode.label, func(t *testing.T) {
					disabled := newResidueScanRedactor(t, row.Level, mode.opts...)
					if disabled.residueDetector != nil {
						t.Fatal("disabled redactor constructed a residue detector")
					}
					if initial := disabled.Report(); initial.ScanStatus != ResidueScanDisabled {
						t.Fatalf("initial disabled ScanStatus = %q, want %q", initial.ScanStatus, ResidueScanDisabled)
					}
					// Install a counting hook anyway so the immutable flag, not nil
					// pointer guarding alone, is proven to prevent scanning.
					disabledCounter := &countingResidueDetector{inner: NewResidueDetector()}
					disabled.residueDetector = disabledCounter

					disabledOutput, err := disabled.RedactTextChecked(row.Input)
					if err != nil {
						t.Fatalf("disabled RedactTextChecked error: %v", err)
					}
					if disabledCounter.calls != 0 {
						t.Fatalf("disabled redactor scanned residue %d times, want 0", disabledCounter.calls)
					}
					if disabledOutput != enabledOutput {
						t.Fatalf("residue switch changed output:\n enabled: %q\ndisabled: %q", enabledOutput, disabledOutput)
					}
					disabledReport := disabled.Report()
					if disabledReport.ScanStatus != ResidueScanDisabled {
						t.Fatalf("disabled ScanStatus = %q, want %q", disabledReport.ScanStatus, ResidueScanDisabled)
					}
					if len(disabledReport.Warnings) != 0 || disabledReport.WarningsDropped != 0 || len(disabledReport.ResidueFindings) != 0 || len(disabledReport.ResidueCounts) != 0 {
						t.Fatalf("disabled redactor populated residue report fields: %+v", disabledReport)
					}
				})
			}
		})
	}
}

func TestResidueScan_WarningLimitBoundsReportAndKeepsCounts(t *testing.T) {
	fixtures := loadResidueScanFixtures(t)
	for _, row := range fixtures.Limit {
		t.Run(row.ID, func(t *testing.T) {
			parts := make([]string, row.Repeat)
			for i := range parts {
				parts[i] = row.Input
			}
			input := strings.Join(parts, row.Separator)

			r := newResidueScanRedactor(t, row.Level, WithResidue(true))
			for range row.Passes {
				r.RedactText(input)
			}

			report := r.Report()
			if report.ScanStatus != ResidueScanRan {
				t.Fatalf("ScanStatus = %q, want %q", report.ScanStatus, ResidueScanRan)
			}
			if len(report.Warnings) != row.WantWarnings {
				t.Fatalf("retained %d warnings, want %d (cap %d)", len(report.Warnings), row.WantWarnings, DefaultResidueWarningLimit)
			}
			if len(report.ResidueFindings) != row.WantWarnings {
				t.Fatalf("retained %d structured findings, want %d (cap %d)", len(report.ResidueFindings), row.WantWarnings, DefaultResidueWarningLimit)
			}
			if report.WarningsDropped != row.WantWarningsDropped {
				t.Fatalf("WarningsDropped = %d, want %d", report.WarningsDropped, row.WantWarningsDropped)
			}
			if got := report.ResidueCounts[row.RuleID]; got != row.WantRuleCount {
				t.Fatalf("ResidueCounts[%s] = %d, want %d", row.RuleID, got, row.WantRuleCount)
			}
		})
	}
}

func TestResidueScan_StatusTransitionsAndErrorPaths(t *testing.T) {
	fixtures := loadResidueScanFixtures(t)
	for _, row := range fixtures.Status {
		t.Run(row.ID, func(t *testing.T) {
			var opts []Option
			switch row.ResidueOption {
			case "true":
				opts = append(opts, WithResidue(true))
			case "false":
				opts = append(opts, WithResidue(false))
			case "default":
			default:
				t.Fatalf("unknown residue_option %q", row.ResidueOption)
			}
			if row.ChunkBytes > 0 || row.CeilingBytes > 0 {
				opts = append(opts, WithMaxInputBytes(MaxInputBytesPolicy{
					ChunkBytes:   row.ChunkBytes,
					CeilingBytes: row.CeilingBytes,
				}))
			}

			r := newResidueScanRedactor(t, row.Level, opts...)
			if row.WantDetectorNil && r.residueDetector != nil {
				t.Fatal("expected nil residueDetector when residue scanning is disabled")
			}

			var counter *countingResidueDetector
			switch {
			case row.Operation == "panic":
				r.residueDetector = panickingResidueDetector{value: row.PanicValue}
			case r.residueDetector != nil && row.CeilingBytes == 0:
				counter = &countingResidueDetector{inner: r.residueDetector}
				r.residueDetector = counter
			case r.residueDetector == nil && row.WantScanCalls == 0:
				counter = &countingResidueDetector{inner: NewResidueDetector()}
				r.residueDetector = counter
			}

			switch row.Operation {
			case "text_checked":
				_, err := r.RedactTextChecked(row.Input)
				if (err != nil) != row.WantError {
					t.Fatalf("RedactTextChecked error = %v, wantError=%v", err, row.WantError)
				}
			case "text_unchecked":
				got := r.RedactText(row.Input)
				if row.WantTextOutputExact != "" && got != row.WantTextOutputExact {
					t.Fatalf("RedactText = %q, want %q", got, row.WantTextOutputExact)
				}
				if row.FollowupInput != "" {
					if followupGot := r.RedactText(row.FollowupInput); followupGot != row.FollowupInput {
						t.Fatalf("followup RedactText = %q, want %q", followupGot, row.FollowupInput)
					}
				}
			case "json_checked", "json_unchecked":
				payload := map[string]any{row.JSONKey: row.Input}
				var out any
				var err error
				if row.Operation == "json_checked" {
					out, err = r.RedactJSONChecked(payload)
					if (err != nil) != row.WantError {
						t.Fatalf("RedactJSONChecked error = %v, wantError=%v", err, row.WantError)
					}
				} else {
					out = r.RedactJSON(payload)
				}
				if row.WantJSONOutputExact != "" {
					gotMap, ok := out.(map[string]any)
					if !ok || gotMap[row.JSONKey] != row.WantJSONOutputExact {
						t.Fatalf("%s output = %#v, want %s=%q", row.Operation, out, row.JSONKey, row.WantJSONOutputExact)
					}
				}
			case "panic":
				got := r.RedactText(row.Input)
				if row.WantTextOutputExact != "" && got != row.WantTextOutputExact {
					t.Fatalf("panic recovery output = %q, want %q", got, row.WantTextOutputExact)
				}
				if row.FollowupInput != "" {
					r.residueDetector = &DefaultResidueDetector{patterns: r.patterns, scans: r.scans}
					if followupGot := r.RedactText(row.FollowupInput); followupGot != row.FollowupInput {
						t.Fatalf("followup RedactText = %q, want %q", followupGot, row.FollowupInput)
					}
				}
			default:
				t.Fatalf("unknown operation %q", row.Operation)
			}

			if counter != nil && counter.calls != row.WantScanCalls {
				t.Fatalf("Scan calls = %d, want %d", counter.calls, row.WantScanCalls)
			}

			report := r.Report()
			if report.ScanStatus != row.WantStatus {
				t.Fatalf("ScanStatus = %q, want %q", report.ScanStatus, row.WantStatus)
			}
			if len(report.ResidueFindings) != row.WantFindings {
				t.Fatalf("ResidueFindings count = %d, want %d (%+v)", len(report.ResidueFindings), row.WantFindings, report.ResidueFindings)
			}
			if row.WantFindings > 0 {
				first := report.ResidueFindings[0]
				if first.RuleID != row.WantRuleID || first.Offset != row.WantFirstOffset {
					t.Fatalf("ResidueFindings[0] = %+v, want RuleID=%q Offset=%d", first, row.WantRuleID, row.WantFirstOffset)
				}
				if report.ResidueCounts[row.WantRuleID] != row.WantRuleCount {
					t.Fatalf("ResidueCounts[%s] = %d, want %d", row.WantRuleID, report.ResidueCounts[row.WantRuleID], row.WantRuleCount)
				}
				wantPrefix := fmt.Sprintf("[%s:%s at %d]", "residue", first.RuleID, first.Offset)
				if !strings.HasPrefix(report.Warnings[0], wantPrefix) {
					t.Fatalf("Warnings[0] = %q does not match ResidueFindings[0] (%s)", report.Warnings[0], wantPrefix)
				}
			}
		})
	}
}

func TestResidueScan_StatusEnumAndReportDefensiveCopy(t *testing.T) {
	if DefaultResidueWarningLimit != 256 {
		t.Fatalf("DefaultResidueWarningLimit = %d, want 256", DefaultResidueWarningLimit)
	}
	wantStatuses := []ResidueScanStatus{ResidueScanDisabled, ResidueScanRan, ResidueScanError}
	if !reflect.DeepEqual(AllResidueScanStatuses, wantStatuses) {
		t.Fatalf("AllResidueScanStatuses = %v, want %v", AllResidueScanStatuses, wantStatuses)
	}
	for _, status := range AllResidueScanStatuses {
		if !status.IsValid() || status.String() == "" {
			t.Fatalf("status %q failed closed-set check", status)
		}
	}
	if ResidueScanStatus("").IsValid() || ResidueScanStatus("other").IsValid() {
		t.Fatal("invalid ResidueScanStatus accepted by IsValid()")
	}

	fixtures := loadResidueScanFixtures(t)
	var sample residueScanParityFixture
	for _, row := range fixtures.Parity {
		if row.WantResidue {
			sample = row
			break
		}
	}
	r := newResidueScanRedactor(t, sample.Level, WithResidue(true))
	r.RedactText(sample.Input)

	snap := r.Report()
	beforeCounts := snap.ResidueCounts[sample.WantRuleID]
	beforeFindings := slices.Clone(snap.ResidueFindings)
	beforeWarnings := slices.Clone(snap.Warnings)
	snap.ResidueCounts[sample.WantRuleID] = -999
	snap.ResidueFindings[0].Offset = -999
	snap.Warnings[0] = snap.Warnings[0] + sample.WantRuleID

	again := r.Report()
	if again.ResidueCounts[sample.WantRuleID] != beforeCounts {
		t.Fatalf("mutating snapshot ResidueCounts mutated internal report: got %d want %d", again.ResidueCounts[sample.WantRuleID], beforeCounts)
	}
	if !reflect.DeepEqual(again.ResidueFindings, beforeFindings) {
		t.Fatalf("mutating snapshot ResidueFindings mutated internal report: got %+v want %+v", again.ResidueFindings, beforeFindings)
	}
	if !slices.Equal(again.Warnings, beforeWarnings) {
		t.Fatalf("mutating snapshot Warnings mutated internal report: got %v want %v", again.Warnings, beforeWarnings)
	}
}

// TestResidueScan_OptionComposesWithScannerAndPolicy guards that WithResidue
// leaves unrelated constructor options intact.
func TestResidueScan_OptionComposesWithScannerAndPolicy(t *testing.T) {
	policy := MaxInputBytesPolicy{ChunkBytes: 1024, CeilingBytes: 4096}
	base, err := NewRedactor(Standard, nil, XDGPaths{}, WithScannerBufSize(1024, 2048), WithMaxInputBytes(policy))
	if err != nil {
		t.Fatalf("NewRedactor base: %v", err)
	}
	explicitOff, err := NewRedactor(Standard, nil, XDGPaths{}, WithScannerBufSize(1024, 2048), WithMaxInputBytes(policy), WithResidue(false))
	if err != nil {
		t.Fatalf("NewRedactor WithResidue(false): %v", err)
	}
	if got := explicitOff.(*DefaultRedactor).scannerConfig; got != base.(*DefaultRedactor).scannerConfig {
		t.Fatalf("WithResidue(false) changed scannerConfig: got %+v want %+v", got, base.(*DefaultRedactor).scannerConfig)
	}
	enabled, err := NewRedactor(Standard, nil, XDGPaths{}, WithScannerBufSize(1024, 2048), WithMaxInputBytes(policy), WithResidue(true))
	if err != nil {
		t.Fatalf("NewRedactor WithResidue(true): %v", err)
	}
	enabledCfg := enabled.(*DefaultRedactor).scannerConfig
	baseCfg := base.(*DefaultRedactor).scannerConfig
	if enabledCfg.initBuf != baseCfg.initBuf || enabledCfg.maxLine != baseCfg.maxLine || enabledCfg.inputPolicy != baseCfg.inputPolicy || !enabledCfg.residueEnabled {
		t.Fatalf("WithResidue(true) altered unrelated config: got %+v want base=%+v with residueEnabled=true", enabledCfg, baseCfg)
	}
}
