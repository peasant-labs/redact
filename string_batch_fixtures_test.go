package redact

import (
	"bytes"
	_ "embed"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const stringBatchFixturePath = "testdata/string_prefilter.yaml"

//go:embed testdata/string_prefilter.yaml
var stringBatchFixtureData []byte

type stringBatchGateFixture struct {
	ID       string        `yaml:"id"`
	Literals []string      `yaml:"literals"`
	Classes  []byteSetSpec `yaml:"classes"`
	MinBytes int           `yaml:"minBytes"`
	FoldCase bool          `yaml:"foldCase"`
}

func (g stringBatchGateFixture) ruleGate() ruleGate {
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

type stringBatchLeafFixture struct {
	Field string `yaml:"field"`
	Value string `yaml:"value"`
}

type stringBatchCollectFixture struct {
	Name   string                   `yaml:"name"`
	Why    string                   `yaml:"why"`
	JSON   string                   `yaml:"json"`
	Leaves []stringBatchLeafFixture `yaml:"leaves"`
}

type stringBatchCandidateFixture struct {
	RuleID string `yaml:"ruleId"`
	Entry  int    `yaml:"entry"`
	Field  string `yaml:"field"`
	Start  int    `yaml:"start"`
	End    int    `yaml:"end"`
}

type stringBatchCandidateCase struct {
	Name  string                        `yaml:"name"`
	Why   string                        `yaml:"why"`
	JSON  string                        `yaml:"json"`
	Gates []stringBatchGateFixture      `yaml:"gates"`
	Want  []stringBatchCandidateFixture `yaml:"want"`
}

type stringBatchOutputCase struct {
	Name string `yaml:"name"`
	Why  string `yaml:"why"`
	JSON string `yaml:"json"`
	Want string `yaml:"want"`
}

type stringBatchChunkWant struct {
	RuleID string `yaml:"ruleId"`
	Entry  int    `yaml:"entry"`
	Field  string `yaml:"field"`
}

type stringBatchChunkCase struct {
	Name       string                 `yaml:"name"`
	Why        string                 `yaml:"why"`
	JSON       string                 `yaml:"json"`
	ChunkBytes int                    `yaml:"chunkBytes"`
	Want       []stringBatchChunkWant `yaml:"want"`
}

type stringBatchFixtures struct {
	RequiredCollectNames   []string                    `yaml:"required_collect_names"`
	Collect                []stringBatchCollectFixture `yaml:"collect"`
	RequiredCandidateNames []string                    `yaml:"required_candidate_names"`
	Candidates             []stringBatchCandidateCase  `yaml:"candidates"`
	RequiredOutputNames    []string                    `yaml:"required_output_names"`
	Outputs                []stringBatchOutputCase     `yaml:"outputs"`
	RequiredChunkNames     []string                    `yaml:"required_chunk_names"`
	Chunking               []stringBatchChunkCase      `yaml:"chunking"`
}

func mustLoadStringBatchFixtures(t *testing.T) stringBatchFixtures {
	t.Helper()
	var loaded stringBatchFixtures
	decoder := yaml.NewDecoder(bytes.NewReader(stringBatchFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&loaded); err != nil {
		t.Fatalf("parse %s: %v; fix the YAML syntax", stringBatchFixturePath, err)
	}
	families := []struct {
		name     string
		manifest []string
		rows     []string
	}{
		{"collect", loaded.RequiredCollectNames, fixtureNames(loaded.Collect, func(row stringBatchCollectFixture) string { return row.Name })},
		{"candidates", loaded.RequiredCandidateNames, fixtureNames(loaded.Candidates, func(row stringBatchCandidateCase) string { return row.Name })},
		{"outputs", loaded.RequiredOutputNames, fixtureNames(loaded.Outputs, func(row stringBatchOutputCase) string { return row.Name })},
		{"chunking", loaded.RequiredChunkNames, fixtureNames(loaded.Chunking, func(row stringBatchChunkCase) string { return row.Name })},
	}
	for _, family := range families {
		if err := requireFixtureNames(stringBatchFixturePath, family.name, family.manifest, family.rows); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range loaded.Collect {
		if row.Why == "" || row.JSON == "" {
			t.Fatalf("%s collect row %q needs a why and a json document", stringBatchFixturePath, row.Name)
		}
	}
	for _, row := range loaded.Candidates {
		if row.Why == "" || row.JSON == "" || len(row.Gates) == 0 {
			t.Fatalf("%s candidate row %q needs a why, a json document and at least one gate", stringBatchFixturePath, row.Name)
		}
	}
	for _, row := range loaded.Outputs {
		if row.Why == "" || row.JSON == "" || row.Want == "" {
			t.Fatalf("%s output row %q needs a why, a json document and an expected document", stringBatchFixturePath, row.Name)
		}
	}
	for _, row := range loaded.Chunking {
		if row.Why == "" || row.JSON == "" || row.ChunkBytes <= 0 {
			t.Fatalf("%s chunk row %q needs a why, a json document and a positive chunk size", stringBatchFixturePath, row.Name)
		}
	}
	return loaded
}

// TestStringBatch_CollectFixtures pins the decoded string leaves of a value and
// their JSON paths.
func TestStringBatch_CollectFixtures(t *testing.T) {
	for _, row := range mustLoadStringBatchFixtures(t).Collect {
		t.Run(row.Name, func(t *testing.T) {
			values, spans := collectLeaves(decodeJSONFixture(t, row.Name, row.JSON))
			got := make([]stringBatchLeafFixture, len(values))
			for i, value := range values {
				if spans[i].entry != i {
					t.Fatalf("leaf %d has entry %d; leaves must be numbered in tree order", i, spans[i].entry)
				}
				got[i] = stringBatchLeafFixture{Field: spans[i].field, Value: value}
			}
			if !reflect.DeepEqual(got, row.Leaves) {
				t.Fatalf("collectLeaves = %+v, want %+v: %s", got, row.Leaves, row.Why)
			}
		})
	}
}

// TestStringBatch_CandidateFixtures pins every gate one pass admits, the leaf
// it admitted it for, and the exact span of that leaf in the joined buffer.
func TestStringBatch_CandidateFixtures(t *testing.T) {
	for _, row := range mustLoadStringBatchFixtures(t).Candidates {
		t.Run(row.Name, func(t *testing.T) {
			values, spans := collectLeaves(decodeJSONFixture(t, row.Name, row.JSON))
			buffer, sentinel, joined, free := joinLeaves(values, spans)
			if !free {
				t.Fatalf("joinLeaves found no free sentinel byte; this row cannot exercise the join: %s", row.Why)
			}
			for _, value := range values {
				if strings.IndexByte(value, sentinel) >= 0 {
					t.Fatalf("sentinel %#x appears in leaf %q; the join must pick a free byte", sentinel, value)
				}
			}
			gates := make([]ruleGate, len(row.Gates))
			for i, gate := range row.Gates {
				gates[i] = gate.ruleGate()
			}
			candidates, facts := prefilterLeaves(buffer, joined, buildGateLiteralIndex(gates))
			if len(facts.bytes) != len(spans) {
				t.Fatalf("batchFacts.bytes has %d entries, want one per leaf (%d)", len(facts.bytes), len(spans))
			}
			for i, span := range joined {
				var want byteSet
				for j := 0; j < len(values[span.entry]); j++ {
					want[values[span.entry][j]>>6] |= uint64(1) << (values[span.entry][j] & 63)
				}
				if facts.bytes[i] != want {
					t.Fatalf("leaf %d byte set = %#v, want the bytes it holds %#v", i, facts.bytes[i], want)
				}
			}
			got := make([]stringBatchCandidateFixture, len(candidates))
			for i, found := range candidates {
				bufferStart, bufferEnd := found.start, found.end
				if found.entry < 0 || found.entry >= len(values) {
					t.Fatalf("candidate %d names entry %d, outside %d leaves", i, found.entry, len(values))
				}
				if got := string(buffer[bufferStart:bufferEnd]); got != values[found.entry] {
					t.Fatalf("candidate %d span covers %q, want leaf %d (%q): the span map must name the leaf whose bytes it covers", i, got, found.entry, values[found.entry])
				}
				if found.field != spans[found.entry].field {
					t.Fatalf("candidate %d field = %q, want the leaf's path %q", i, found.field, spans[found.entry].field)
				}
				got[i] = stringBatchCandidateFixture{RuleID: found.ruleID, Entry: found.entry, Field: found.field, Start: bufferStart, End: bufferEnd}
			}
			if !reflect.DeepEqual(got, row.Want) {
				t.Fatalf("candidates = %+v, want %+v: %s", got, row.Want, row.Why)
			}
		})
	}
}

// TestStringBatch_OutputFixtures pins the redacted document for production
// gates, so a value rule keeps the exact span detection finds.
func TestStringBatch_OutputFixtures(t *testing.T) {
	for _, row := range mustLoadStringBatchFixtures(t).Outputs {
		t.Run(row.Name, func(t *testing.T) {
			r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
			value := decodeJSONFixture(t, row.Name, row.JSON)
			want := decodeJSONFixture(t, row.Name+" wanted", row.Want)
			got := r.RedactJSON(value)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("RedactJSON = %#v, want %#v: %s", got, want, row.Why)
			}
			baseline, err := r.walkJSONBatch(value, nil, false, nil)
			if err != nil {
				t.Fatalf("per-leaf walk failed: %v", err)
			}
			if !reflect.DeepEqual(got, baseline) {
				t.Fatalf("RedactJSON = %#v, per-leaf walk = %#v: the batched prefilter changed the output", got, baseline)
			}
		})
	}
}

// TestStringBatch_ChunkingFixtures pins that a small engine chunk answers the
// same gates as one unchunked pass.
func TestStringBatch_ChunkingFixtures(t *testing.T) {
	for _, row := range mustLoadStringBatchFixtures(t).Chunking {
		t.Run(row.Name, func(t *testing.T) {
			value := decodeJSONFixture(t, row.Name, row.JSON)
			values, spans := collectLeaves(value)
			normalize := func(found []candidate) []stringBatchChunkWant {
				out := make([]stringBatchChunkWant, len(found))
				for i, c := range found {
					out[i] = stringBatchChunkWant{RuleID: c.ruleID, Entry: c.entry, Field: c.field}
				}
				return out
			}
			small := mustNewRedactor(t, Standard, nil, WithMaxInputBytes(MaxInputBytesPolicy{ChunkBytes: row.ChunkBytes, CeilingBytes: 1 << 20})).(*DefaultRedactor)
			got := normalize(small.prefilterCandidates(values, spans))
			if !reflect.DeepEqual(got, row.Want) {
				t.Fatalf("chunked candidates = %+v, want %+v: %s", got, row.Want, row.Why)
			}
			large := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
			if one := normalize(large.prefilterCandidates(values, spans)); !reflect.DeepEqual(one, got) {
				t.Fatalf("unchunked candidates = %+v, chunked = %+v: a chunk boundary changed the admitted gates", one, got)
			}
		})
	}
}

// TestStringBatch_AdmissionNeverDropsAGatedRule replays every reviewed rule
// input through the batch and asserts that a gate the per-rule path admits is
// always admitted by the batch.
func TestStringBatch_AdmissionNeverDropsAGatedRule(t *testing.T) {
	var inputs []string
	for _, family := range mustLoadRuleFixtures(t).Rules {
		for _, c := range family.Cases {
			inputs = append(inputs, c.Input)
		}
	}
	falsePositives, err := LoadFalsePositiveFixtures()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range falsePositives {
		if row.Level == Maximum {
			continue // the publish path batches at Standard; Maximum keeps the per-rule gates
		}
		inputs = append(inputs, row.Input)
	}
	for _, row := range loadDetectFixtures(t).Parity {
		inputs = append(inputs, row.Input)
	}
	if len(inputs) == 0 {
		t.Fatal("no reviewed inputs loaded; the batch would be checked against nothing")
	}
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	active := r.activeRules()
	for _, input := range inputs {
		batch := r.jsonBatch([]any{input})
		admit := batch.admission(input)
		for index, rule := range active {
			gate, gated := ruleGates[rule.Pattern]
			if !gated || !admits(gate, input) {
				continue
			}
			if !admit.admits(index) {
				t.Fatalf("batch rejected rule %q for %q, but the per-rule gate admits it", rule.ID, input)
			}
		}
	}
}

// TestStringBatch_UngatedRuleIsAlwaysAdmitted pins that a rule with no gate is
// admitted even for a leaf the pass filters.
func TestStringBatch_UngatedRuleIsAlwaysAdmitted(t *testing.T) {
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	leaf := "ordinary prose with no vendor literal and no byte class witness"
	admit := r.jsonBatch([]any{leaf}).admission(leaf)
	filtered := false
	for index, rule := range r.activeRules() {
		if _, gated := ruleGates[rule.Pattern]; gated {
			filtered = filtered || !admit.admits(index)
			continue
		}
		if !admit.admits(index) {
			t.Fatalf("ungated rule %q is not admitted for a leaf; an ungated rule is always a candidate", rule.ID)
		}
	}
	if !filtered {
		t.Fatal("the batch admitted every gated rule for the leaf; this row cannot prove an ungated rule survives filtering")
	}
}

// TestStringBatch_MaximumUsesPerRuleGates pins that Maximum, whose code-block
// step rewrites a leaf before detection, does not batch.
func TestStringBatch_MaximumUsesPerRuleGates(t *testing.T) {
	r := mustNewRedactor(t, Maximum, nil).(*DefaultRedactor)
	if batch := r.jsonBatch([]any{"xoxb-123456789012-abcdefghijklm"}); batch != nil {
		t.Fatalf("jsonBatch = %v at Maximum, want nil so the per-rule gates answer", batch)
	}
}

// TestStringBatch_RecordsLiterals pins the literal facts the pass reports.
func TestStringBatch_RecordsLiterals(t *testing.T) {
	gates := buildGateLiteralIndex([]ruleGate{{id: "witness", requiredLiterals: []string{"needle"}}})
	values := []string{"a needle b", "haystack"}
	spans := []leafSpan{{entry: 0, field: "$[0]"}, {entry: 1, field: "$[1]"}}
	buffer, _, joined, free := joinLeaves(values, spans)
	if !free {
		t.Fatal("expected a free sentinel byte for printable leaves")
	}
	_, facts := prefilterLeaves(buffer, joined, gates)
	if !facts.literals["needle"] {
		t.Fatalf("batchFacts.literals = %v, want the required literal seen in the batch", facts.literals)
	}
}

// TestStringBatch_SplitsWhenNoSentinelIsFree pins the fallback when the leaves
// hold every byte value: the batch splits and still answers each leaf.
func TestStringBatch_SplitsWhenNoSentinelIsFree(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	values := []string{string(all), "needle"}
	spans := []leafSpan{{entry: 0, field: "$[0]"}, {entry: 1, field: "$[1]"}}
	if _, _, _, free := joinLeaves(values, spans); free {
		t.Fatal("joinLeaves found a free sentinel in a leaf that holds every byte value")
	}
	gates := buildGateLiteralIndex([]ruleGate{{id: "witness", requiredLiterals: []string{"needle"}}})
	found := prefilterRange(values, spans, 0, 2, gates)
	if len(found) != 1 || found[0].entry != 1 || found[0].ruleID != "witness" {
		t.Fatalf("split candidates = %+v, want one witness candidate for leaf 1", found)
	}
}

// assertJSONBatchParity asserts that the batched JSON path returns exactly what
// the per-leaf path returns for the same value.
func assertJSONBatchParity(t *testing.T, r *DefaultRedactor, label string, value any) {
	t.Helper()
	got := r.RedactJSON(value)
	baseline, err := r.walkJSONBatch(value, nil, false, nil)
	if err != nil {
		t.Fatalf("%s: per-leaf walk failed: %v", label, err)
	}
	if !reflect.DeepEqual(got, baseline) {
		t.Fatalf("%s: batched RedactJSON = %#v, per-leaf walk = %#v", label, got, baseline)
	}
}

// TestStringBatch_RuleFixtureParity replays every reviewed rule case through
// both JSON paths and requires byte-identical output.
func TestStringBatch_RuleFixtureParity(t *testing.T) {
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	for _, family := range mustLoadRuleFixtures(t).Rules {
		for _, c := range family.Cases {
			assertJSONBatchParity(t, r, family.RuleID+"/"+c.Name, []any{c.Input})
		}
	}
}

// TestStringBatch_FalsePositiveParity replays the detect-secrets corpus through
// both JSON paths and requires byte-identical output.
func TestStringBatch_FalsePositiveParity(t *testing.T) {
	cases, err := LoadFalsePositiveFixtures()
	if err != nil {
		t.Fatal(err)
	}
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	for _, row := range cases {
		if row.Level == Maximum {
			continue
		}
		assertJSONBatchParity(t, r, row.Name, []any{row.Input})
	}
}

// TestStringBatch_DetectFixtureParity replays the detector parity inputs through
// both JSON paths.
func TestStringBatch_DetectFixtureParity(t *testing.T) {
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	for _, row := range loadDetectFixtures(t).Parity {
		assertJSONBatchParity(t, r, row.ID, []any{row.Input})
	}
}

// TestStringBatch_RedactorFixtureParity replays the redactor behavior corpus,
// including the reviewed JSON key documents, through both JSON paths.
func TestStringBatch_RedactorFixtureParity(t *testing.T) {
	fixtures := loadRedactorBehaviorFixtures(t)
	var values []struct {
		label string
		value any
	}
	for _, row := range fixtures.Secrets {
		values = append(values, struct {
			label string
			value any
		}{"secrets/" + row.ID, []any{row.Input}})
	}
	for _, row := range fixtures.PII {
		values = append(values, struct {
			label string
			value any
		}{"pii/" + row.ID, []any{row.Input}})
	}
	for _, row := range fixtures.Paths {
		values = append(values, struct {
			label string
			value any
		}{"paths/" + row.ID, []any{row.Input}})
	}
	for _, row := range fixtures.TextOutputs {
		values = append(values, struct {
			label string
			value any
		}{"outputs/" + row.ID, []any{row.Input}})
	}
	for _, row := range fixtures.JSONKeys {
		values = append(values, struct {
			label string
			value any
		}{"json_keys/" + row.ID, decodeJSONFixture(t, row.ID, row.JSON)})
	}
	for _, row := range fixtures.ObservedJSONKeys {
		values = append(values, struct {
			label string
			value any
		}{"observed_keys/" + row.ID, decodeJSONFixture(t, row.ID, row.JSON)})
	}
	for _, row := range fixtures.InactiveJSONKeyRules {
		values = append(values, struct {
			label string
			value any
		}{"inactive_keys/" + row.ID, decodeJSONFixture(t, row.ID, row.JSON)})
	}
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	for _, row := range values {
		assertJSONBatchParity(t, r, row.label, row.value)
	}
}

// TestStringBatch_TitleParity replays the title corpus through both JSON paths.
func TestStringBatch_TitleParity(t *testing.T) {
	fixtures, err := loadTitleFixtures()
	if err != nil {
		t.Fatal(err)
	}
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	for _, row := range fixtures.Cases {
		if row.Input == "" {
			continue
		}
		assertJSONBatchParity(t, r, row.Name, []any{row.Input})
	}
}

// TestEnginePrefilterChunkParity pins that a JSON document above the 64 MiB
// engine chunk is prefilted in more than one pass with the same match set. It
// runs under make perf, which enables the gate, and is skipped elsewhere so the
// ordinary suite stays bounded.
func TestEnginePrefilterChunkParity(t *testing.T) {
	if !enginePerfEnv.GateEnabled {
		t.Skip("the multi-chunk document runs in make perf, outside the ordinary suite")
	}
	const leafBytes = 1 << 20
	total := DefaultMaxInputBytesPolicy.ChunkBytes + (4 << 10)
	filler := strings.Repeat("synthetic build succeeded; output line.\n", leafBytes/40+1)
	leaves := make([]any, 0, total/leafBytes+2)
	for written, index := 0, 0; written < total; index++ {
		leaf := filler[:min(leafBytes, total-written)]
		if index == 0 {
			leaf = " alice@example.test " + leaf
		}
		leaves = append(leaves, leaf)
		written += len(leaf)
	}
	value := []any{leaves, "note: contact alice@example.test"}
	r := mustNewRedactor(t, Standard, nil).(*DefaultRedactor)
	assertJSONBatchParity(t, r, "document_above_chunk", value)
	if batch := r.jsonBatch(value); batch == nil {
		t.Fatal("jsonBatch = nil above the chunk; the document must still batch")
	}
	redacted := r.RedactJSON(value).([]any)
	lines, ok := redacted[0].([]any)
	if !ok || len(lines) != len(leaves) {
		t.Fatalf("redacted document lost its leaf list; want %d lines", len(leaves))
	}
	if first, ok := lines[0].(string); !ok || !strings.Contains(first, "<EMAIL>") {
		t.Fatal("the planted email in the first leaf above the chunk was not redacted")
	}
	if last, ok := lines[len(lines)-1].(string); !ok || !strings.Contains(last, "synthetic build succeeded") {
		t.Fatal("the last leaf above the chunk lost its content")
	}
	if note, ok := redacted[1].(string); !ok || !strings.Contains(note, "<EMAIL>") {
		t.Fatal("the note beside the leaf list above the chunk was not redacted")
	}
}
