package perf

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// gateCaseName identifies a reviewed comparator case in the fixture.
type gateCaseName string

const (
	gateWithinBudget         gateCaseName = "within_budget"
	gateTimeRegression       gateCaseName = "time_regression"
	gateAllocationRegression gateCaseName = "allocation_regression"
	gateMissingRow           gateCaseName = "missing_row"
	gateUnpricedRule         gateCaseName = "unpriced_rule"
	gateCIAllocation         gateCaseName = "ci_retains_allocation_gate"
	gateCITimeOnly           gateCaseName = "ci_reports_time_only"
)

var gateCaseNames = []gateCaseName{
	gateWithinBudget,
	gateTimeRegression,
	gateAllocationRegression,
	gateMissingRow,
	gateUnpricedRule,
	gateCIAllocation,
	gateCITimeOnly,
}

func parseGateCaseName(value string) (gateCaseName, error) {
	for _, name := range gateCaseNames {
		if string(name) == value {
			return name, nil
		}
	}
	return "", &fixtureNameError{family: "gate case", value: value}
}

// parseCaseName identifies a reviewed benchmark-output parse case.
type parseCaseName string

const (
	parseComplete           parseCaseName = "complete"
	parseEmpty              parseCaseName = "empty"
	parsePartial            parseCaseName = "partial"
	parseMissingAllocations parseCaseName = "missing_allocations"
	parseNonFinite          parseCaseName = "non_finite"
	parseSingleCPUSuffix    parseCaseName = "single_cpu_suffix"
)

var parseCaseNames = []parseCaseName{
	parseComplete,
	parseEmpty,
	parsePartial,
	parseMissingAllocations,
	parseNonFinite,
	parseSingleCPUSuffix,
}

func parseOutputCaseName(value string) (parseCaseName, error) {
	for _, name := range parseCaseNames {
		if string(name) == value {
			return name, nil
		}
	}
	return "", &fixtureNameError{family: "parse case", value: value}
}

// gateUnit names the priced unit a case perturbs. The empty value leaves every
// unit untouched.
type gateUnit string

const (
	gateNoUnit      gateUnit = ""
	gateNsPerOp     gateUnit = UnitNsPerOp
	gateBytesPerOp  gateUnit = UnitBytesPerOp
	gateAllocsPerOp gateUnit = UnitAllocsPerOp
)

type fixtureNameError struct {
	family string
	value  string
}

func (e *fixtureNameError) Error() string {
	return "engine performance gate fixture has an unreviewed " + e.family + " " + e.value
}

type gateCase struct {
	Name   string  `yaml:"name"`
	Factor float64 `yaml:"factor"`
	Unit   string  `yaml:"unit"`
	Timing bool    `yaml:"timing"`
	Fails  bool    `yaml:"fails"`
	Remove bool    `yaml:"remove"`
	Extra  bool    `yaml:"extra"`
	Error  bool    `yaml:"error"`
}

type parseCase struct {
	Name    string `yaml:"name"`
	Line    string `yaml:"line"`
	Samples int    `yaml:"samples"`
	Error   bool   `yaml:"error"`
}

type gateFixture struct {
	RequiredNames      []string    `yaml:"required_names"`
	Cases              []gateCase  `yaml:"cases"`
	Baseline           Budget      `yaml:"baseline"`
	RequiredParseNames []string    `yaml:"required_parse_names"`
	ParseCases         []parseCase `yaml:"parse_cases"`
	RecordLine         string      `yaml:"record_line"`
}

const enginePerfGateFixturePath = "testdata/engine_perf_gate_cases.yaml"

func loadGateFixture(t *testing.T) gateFixture {
	t.Helper()
	data, err := os.ReadFile(enginePerfGateFixturePath)
	if err != nil {
		t.Fatalf("read gate fixture: %v", err)
	}
	var fixture gateFixture
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatalf("parse gate fixture: %v", err)
	}
	return fixture
}

func requireReviewedNames(t *testing.T, family string, listed []string, reviewed []string, parse func(string) (string, error)) {
	t.Helper()
	seen := make(map[string]struct{}, len(listed))
	names := make([]string, 0, len(listed))
	for _, value := range listed {
		name, err := parse(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, duplicate := seen[name]; duplicate {
			t.Fatalf("%s lists duplicate name %q; keep every reviewed case once", family, name)
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	slices.Sort(names)
	sorted := slices.Clone(reviewed)
	slices.Sort(sorted)
	if !slices.Equal(names, sorted) {
		t.Fatalf("%s manifest is %v but the reviewed set is %v; name every reviewed case exactly once", family, names, sorted)
	}
}

func TestGateFixtureCases(t *testing.T) {
	fixture := loadGateFixture(t)
	parseGate := func(value string) (string, error) {
		name, err := parseGateCaseName(value)
		return string(name), err
	}
	requireReviewedNames(t, "gate case manifest", fixture.RequiredNames, gateNameStrings(), parseGate)
	caseNames := make([]string, len(fixture.Cases))
	for i, row := range fixture.Cases {
		caseNames[i] = row.Name
	}
	requireReviewedNames(t, "gate cases", caseNames, fixture.RequiredNames, parseGate)
	for _, row := range fixture.Cases {
		name, err := parseGateCaseName(row.Name)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(string(name), func(t *testing.T) {
			baseline := cloneBudget(fixture.Baseline)
			measured := cloneRows(baseline.Baselines)
			unit := gateUnit(row.Unit)
			if unit != gateNoUnit {
				measured["Construction"][string(unit)] *= row.Factor
			}
			if row.Remove {
				delete(measured, "Construction")
			}
			if row.Extra {
				measured["Rule/new_rule"] = cloneRow(measured["Construction"])
			}
			failures, err := Compare(measured, baseline, row.Timing)
			if row.Error {
				if err == nil {
					t.Fatal("a changed benchmark membership must fail closed")
				}
				return
			}
			if err != nil {
				t.Fatalf("compare: %v", err)
			}
			if got := len(failures) > 0; got != row.Fails {
				t.Fatalf("failures=%v; want fails=%v", failures, row.Fails)
			}
			if len(failures) > 0 {
				if !strings.Contains(failures[0], "Construction") || !strings.Contains(failures[0], string(unit)) || !strings.Contains(failures[0], "baseline=") {
					t.Fatalf("failure %q must name the benchmark, the unit and the baseline", failures[0])
				}
			}
		})
	}
}

func TestParseFixtureCases(t *testing.T) {
	fixture := loadGateFixture(t)
	parseOutput := func(value string) (string, error) {
		name, err := parseOutputCaseName(value)
		return string(name), err
	}
	requireReviewedNames(t, "parse case manifest", fixture.RequiredParseNames, parseNameStrings(), parseOutput)
	rowNames := make([]string, len(fixture.ParseCases))
	for i, row := range fixture.ParseCases {
		rowNames[i] = row.Name
	}
	requireReviewedNames(t, "parse cases", rowNames, fixture.RequiredParseNames, parseOutput)
	for _, row := range fixture.ParseCases {
		name, err := parseOutputCaseName(row.Name)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(string(name), func(t *testing.T) {
			output := ""
			for i := 0; i < row.Samples; i++ {
				if i > 0 {
					output += "\n"
				}
				output += row.Line
			}
			rows, err := Parse(output)
			if row.Error {
				if err == nil {
					t.Fatal("unreadable benchmark output must fail closed")
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(rows) != len(fixture.Baseline.Baselines) {
				t.Fatalf("rows=%v; want %v", rows, fixture.Baseline.Baselines)
			}
			for name, want := range fixture.Baseline.Baselines {
				got, ok := rows[name]
				if !ok {
					t.Fatalf("missing row %q", name)
				}
				for unit, wantValue := range want {
					if got[unit] != wantValue {
						t.Fatalf("%s %s = %v; want %v", name, unit, got[unit], wantValue)
					}
				}
			}
		})
	}
}

// TestRecordFiltersThroughputAndRoundTripsCompare guards that auxiliary MB/s
// metrics emitted by testing.B.SetBytes are excluded when parsing and recording
// so recorded budgets match UnitsFor and pass Compare and TestEnginePerfBudgetCoverage.
func TestRecordFiltersThroughputAndRoundTripsCompare(t *testing.T) {
	fixture := loadGateFixture(t)
	if fixture.RecordLine == "" {
		t.Fatal("gate fixture record_line missing")
	}
	var output strings.Builder
	for i := range Samples {
		if i > 0 {
			output.WriteByte('\n')
		}
		output.WriteString(fixture.RecordLine)
	}
	rows, err := Parse(output.String())
	if err != nil {
		t.Fatalf("Parse(record_line): %v", err)
	}
	for name, row := range rows {
		wantUnits := UnitsFor(name)
		if len(row) != len(wantUnits) {
			t.Fatalf("Parse %s retained %d units (%v), want %d (%v)", name, len(row), row, len(wantUnits), wantUnits)
		}
		for unit := range row {
			if _, ok := wantUnits[unit]; !ok {
				t.Fatalf("Parse %s retained unexpected unit %q", name, unit)
			}
		}
	}
	// Prove Record also strips unpriced keys when handed a raw multi-unit Row directly.
	rawRows := cloneRows(rows)
	for name, row := range rawRows {
		row["MB/s"] = 486.59
		rawRows[name] = row
	}
	budget := cloneBudget(fixture.Baseline)
	Record(&budget, rawRows)
	for name, row := range budget.Baselines {
		wantUnits := UnitsFor(name)
		if len(row) != len(wantUnits) {
			t.Fatalf("%s: recorded %d units (%v), want %d (%v)", name, len(row), row, len(wantUnits), wantUnits)
		}
		for unit := range row {
			if _, ok := wantUnits[unit]; !ok {
				t.Fatalf("%s: unexpected recorded unit %q", name, unit)
			}
		}
	}
	failures, err := Compare(rows, budget, true)
	if err != nil {
		t.Fatalf("Compare after Record: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("Compare after Record reported failures: %v", failures)
	}
}

func gateNameStrings() []string {
	names := make([]string, 0, len(gateCaseNames))
	for _, name := range gateCaseNames {
		names = append(names, string(name))
	}
	return names
}

func parseNameStrings() []string {
	names := make([]string, 0, len(parseCaseNames))
	for _, name := range parseCaseNames {
		names = append(names, string(name))
	}
	return names
}

func cloneBudget(budget Budget) Budget {
	cloned := budget
	cloned.AllocationSlack = make(map[string]float64, len(budget.AllocationSlack))
	for unit, value := range budget.AllocationSlack {
		cloned.AllocationSlack[unit] = value
	}
	cloned.RequiredNames = slices.Clone(budget.RequiredNames)
	cloned.Baselines = cloneRows(budget.Baselines)
	return cloned
}

func cloneRows(rows map[string]Row) map[string]Row {
	cloned := make(map[string]Row, len(rows))
	for name, row := range rows {
		cloned[name] = cloneRow(row)
	}
	return cloned
}

func cloneRow(row Row) Row {
	cloned := make(Row, len(row))
	for unit, value := range row {
		cloned[unit] = value
	}
	return cloned
}

func TestParseEnvAndSubprocessEnv(t *testing.T) {
	lookupFrom := func(m map[EnvVar]string) func(string) (string, bool) {
		return func(key string) (string, bool) {
			val, ok := m[EnvVar(key)]
			return val, ok
		}
	}

	if cfg := ParseEnv(lookupFrom(nil)); cfg.GateEnabled || cfg.ApprovedCorpusDir != "" {
		t.Fatalf("empty env = %+v; want GateEnabled=false and empty ApprovedCorpusDir", cfg)
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{raw: string(GateModeEnabled), want: true},
		{raw: " " + string(GateModeEnabled) + " ", want: true},
		{raw: "0", want: false},
		{raw: "true", want: false},
		{raw: "", want: false},
	} {
		cfg := ParseEnv(lookupFrom(map[EnvVar]string{EnvGateMode: tc.raw}))
		if cfg.GateEnabled != tc.want {
			t.Errorf("ParseEnv(%q).GateEnabled = %v; want %v", tc.raw, cfg.GateEnabled, tc.want)
		}
	}

	dirCfg := ParseEnv(lookupFrom(map[EnvVar]string{EnvApprovedCorpusDir: "  /tmp/corpus  "}))
	if dirCfg.ApprovedCorpusDir != "/tmp/corpus" {
		t.Fatalf("ApprovedCorpusDir = %q; want /tmp/corpus", dirCfg.ApprovedCorpusDir)
	}

	base := []string{"PATH=/usr/bin"}
	out := SubprocessEnv(base)
	if len(base) != 1 || base[0] != "PATH=/usr/bin" {
		t.Fatalf("SubprocessEnv mutated base slice: %v", base)
	}
	parsed := ParseEnv(func(key string) (string, bool) {
		for _, entry := range out {
			if k, v, ok := strings.Cut(entry, "="); ok && k == key {
				return v, true
			}
		}
		return "", false
	})
	if !parsed.GateEnabled {
		t.Fatalf("SubprocessEnv(%v) did not round-trip GateEnabled=true via ParseEnv", out)
	}
}
