package redact

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/peasant-labs/schema"
)

// Redactor applies privacy-preserving redaction to text, JSON values, and session metadata.
// All methods are safe for concurrent use.
type Redactor interface {
	// Detect scans input for sensitive patterns at the configured level.
	// Returns matches sorted by offset, and longest first at one offset. Does
	// NOT modify input.
	// Returns nil if no patterns match.
	Detect(input string) []Match

	// Redact replaces match spans in input with redaction placeholders.
	// Does NOT re-scan — operates only on the provided matches.
	// Returns input unchanged if matches is nil or empty.
	Redact(input string, matches []Match) string

	// RedactText is the single-step convenience API: equivalent to r.Redact(input, r.Detect(input)).
	// Applies regex rules and entropy detection to plain text.
	RedactText(input string) string
	// RedactJSON recursively applies RedactText to all string values in a JSON-decoded value.
	// A string value under an object key that names a secret, and a private
	// member of a JSON Web Key, is replaced whole.
	RedactJSON(value any) any
	// RedactMetadata applies RedactText to sensitive fields in a DEEP COPY of the metadata.
	// The original pointer is never mutated.
	RedactMetadata(meta *schema.UnifiedMetadata) *schema.UnifiedMetadata
	// Report returns an aggregate of all redactions performed so far.
	// The Matches field contains all matches from the last Detect() call only (not accumulated).
	Report() RedactionReport
	// Level returns the redaction level as a string (e.g. "minimal", "standard", "maximum").
	Level() string
	// RuleSetVersion returns the semantic version of the compiled rule set (e.g. "1.1.0").
	// Populated into RedactionInfo.RuleSetVersion on every redaction write.
	RuleSetVersion() string
}

// RedactionReport summarises what has been redacted across all calls on a single Redactor.
type RedactionReport struct {
	TotalRedactions int
	Counts          map[string]int    // rule ID → redaction count
	Categories      []string          // categories that fired at least once
	ScanStatus      ResidueScanStatus // advisory residue scan state: disabled from construction, or ran / error once redaction runs (error is sticky)
	Warnings        []string          // formatted residue warnings (capped at DefaultResidueWarningLimit) and any input-refusal diagnostics
	WarningsDropped int               // warnings omitted after Warnings reached DefaultResidueWarningLimit
	ResidueCounts   map[string]int    // residue rule ID → total matches seen across all passes
	ResidueFindings []ResidueFinding  // structured residue hits retained up to DefaultResidueWarningLimit
	// Matches contains all matches from the last Detect() call.
	// This is last-call-only (not accumulated across multiple Detect calls).
	// In-memory only — never serialised to disk or network.
	Matches []Match
}

// DefaultRedactor is the production implementation of Redactor.
// It is safe for concurrent use via an internal mutex.
type DefaultRedactor struct {
	level               RedactionLevel
	mu                  sync.Mutex
	report              RedactionReport
	categories          map[string]bool // internal set for O(1) dedup; exported as []string via Report()
	astAnonymizer       ASTAnonymizer   // AST code anonymization (v2, Maximum only)
	residueEnabled      bool            // true only when WithResidue(true) is supplied (default false)
	residueDetector     ResidueDetector // post-redaction advisory scanner (nil when residueEnabled is false)
	userRules           []Rule          // v3: compiled from userPatterns at construction; read-only after init
	lastMatches         []Match         // matches from the last Detect() call (last-call-only, not accumulated)
	scannerConfig       scannerConfig   // immutable options supplied at construction
	configuredRuleCount int             // source boundary before generated XDG rules
	patterns            compiledPatterns
	scans               *patternScanner
}

// XDGPaths holds resolved XDG base directory paths for custom path redaction.
// Zero values mean "not configured" — no extra rules generated.
// These are injected at construction time to keep the redactor testable with no OS state.
type XDGPaths struct {
	DataHome   string // resolved $XDG_DATA_HOME (default: ~/.local/share)
	ConfigHome string // resolved $XDG_CONFIG_HOME (default: ~/.config)
	StateHome  string // resolved $XDG_STATE_HOME (default: ~/.local/state)
}

// NewRedactor returns a Redactor configured for the given level, user-defined patterns,
// and XDG path rules.
//
// userPatterns are compiled at construction time. An invalid regex in any pattern causes
// NewRedactor to return an error immediately (fail-closed: no partial redactor is returned).
// User pattern categories must be one of the known variants (CategorySecrets, CategoryPII,
// CategoryPaths, CategoryProject). User patterns inherit the category's default minimum:
// secrets and paths at Minimal, PII and project identity at Standard.
//
// xdg generates additional path redaction rules for non-standard XDG locations where
// the username may appear outside /home/ or /Users/ prefixes.
//
// At Maximum level, the ASTAnonymizer is a FallbackAnonymizer that uses
// TreeSitterAnonymizer as the primary and RegexAnonymizer as the fallback
// (see newMaximumAnonymizer in maximum_cgo.go). Because tree-sitter is a cgo
// dependency, Maximum is available ONLY in cgo builds: in a !cgo binary
// (redact.MaximumAvailable == false) NewRedactor(Maximum) returns an actionable
// error rather than silently degrading. At Standard/Minimal levels, the
// ASTAnonymizer is not used at Standard/Minimal; fenced code remains intact and
// the level-gated rules scan it like any other text.
func NewRedactor(level RedactionLevel, userPatterns []UserPattern, xdg XDGPaths, opts ...Option) (Redactor, error) {
	return newRedactorWithEngine(selectEngine(), level, userPatterns, xdg, opts...)
}

func newRedactorWithEngine(e engine, level RedactionLevel, userPatterns []UserPattern, xdg XDGPaths, opts ...Option) (Redactor, error) {
	cfg := defaultScannerConfig()
	for i, opt := range opts {
		if opt == nil {
			return nil, scannerOptionError("NewRedactor", fmt.Sprintf("constructor option at index %d is nil", i), cfg, nil)
		}
		opt(&cfg)
	}
	if err := validateScannerConfig("NewRedactor", cfg); err != nil {
		return nil, err
	}
	if err := cfg.inputPolicy.Validate(); err != nil {
		return nil, err
	}
	if !level.IsValid() {
		return nil, &actionableError{
			what:  fmt.Sprintf("redaction level %q is invalid", level),
			why:   "NewRedactor accepts only minimal, standard, or maximum",
			where: "redact.NewRedactor",
			when:  "constructing a redactor before any content was scanned",
			means: "no redactor was created, so the caller cannot safely scan or redact content",
			fix:   "pass redact.Minimal, redact.Standard, or redact.Maximum",
		}
	}
	if err := validateRuleActivationMetadata(Rules); err != nil {
		return nil, err
	}
	if err := validateValueRules(Rules); err != nil {
		return nil, err
	}
	if err := validateRuleGates(Rules); err != nil {
		return nil, err
	}

	userRules, err := compileUserPatterns(userPatterns)
	if err != nil {
		return nil, err
	}

	if err := validateMaximumAvailability(level, MaximumAvailable); err != nil {
		return nil, err
	}

	// Generate XDG path rules for non-standard XDG locations.
	configuredRuleCount := len(userRules)
	xdgRules := buildXDGRules(xdg)
	userRules = append(userRules, xdgRules...)

	var residueRules []ResidueRule
	if cfg.residueEnabled {
		residueRules = ResidueRules
	}
	patterns, err := compileRulePatterns(e, Rules, userRules, residueRules)
	if err != nil {
		return nil, err
	}
	// Re-check the live tables so a rule appended after the compile snapshot
	// cannot start up with a hole that would panic at lookup.
	if err := verifyCompiledPatterns(patterns, Rules, userRules, residueRules); err != nil {
		return nil, err
	}

	var anon ASTAnonymizer
	if level == Maximum {
		// Reachable only when MaximumAvailable == true (guarded above). The
		// factory is build-tag-gated: tree-sitter-backed in cgo builds
		// (maximum_cgo.go), unreachable dead-code in !cgo (maximum_nocgo.go).
		anon = newMaximumAnonymizer()
	} else {
		anon = NewRegexAnonymizer()
	}
	scans := newPatternScanner(cfg.inputPolicy, e, Rules, userRules, residueRules)
	var detector ResidueDetector
	var initialScanStatus ResidueScanStatus
	if cfg.residueEnabled {
		detector = &DefaultResidueDetector{patterns: patterns, scans: scans}
	} else {
		initialScanStatus = ResidueScanDisabled
	}
	return &DefaultRedactor{
		level: level,
		report: RedactionReport{
			Counts:        make(map[string]int),
			ScanStatus:    initialScanStatus,
			ResidueCounts: make(map[string]int),
		},
		categories:          make(map[string]bool),
		astAnonymizer:       anon,
		residueEnabled:      cfg.residueEnabled,
		residueDetector:     detector,
		userRules:           userRules,
		configuredRuleCount: configuredRuleCount,
		scannerConfig:       cfg,
		patterns:            patterns,
		scans:               scans,
	}, nil
}

func compileUserPatterns(userPatterns []UserPattern) ([]Rule, error) {
	userRules := make([]Rule, 0, len(userPatterns))
	for i, p := range userPatterns {
		if p.ID == "" {
			return nil, &actionableError{
				what:  fmt.Sprintf("user redaction pattern at index %d has an empty ID", i),
				why:   "every configured pattern needs a stable non-empty identifier",
				where: "redact.compileUserPatterns",
				when:  "NewRedactor compiled configured user patterns before scanning content",
				means: "the pattern cannot be reported or audited safely, so no redactor was created",
				fix:   "set a unique non-empty id for the configured pattern",
			}
		}
		if !p.Category.IsValid() {
			return nil, &actionableError{
				what:  fmt.Sprintf("user redaction pattern %q has invalid category %q", p.ID, p.Category),
				why:   "user patterns must use one of the canonical semantic categories",
				where: "redact.compileUserPatterns",
				when:  "NewRedactor compiled configured user patterns before scanning content",
				means: "the pattern's default activation level cannot be determined, so no redactor was created",
				fix:   "set category to secrets, pii, paths, or project",
			}
		}
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return nil, &actionableError{
				what:  fmt.Sprintf("user redaction pattern %q has an invalid regular expression", p.ID),
				why:   "the pattern is not a valid Go regular expression",
				where: "redact.compileUserPatterns",
				when:  "NewRedactor compiled configured user patterns before scanning content",
				means: "the pattern cannot be matched safely, so no redactor was created",
				fix:   fmt.Sprintf("correct the regular expression for configured pattern %q", p.ID),
				cause: err,
			}
		}
		userRules = append(userRules, Rule{
			ID:          p.ID,
			Category:    p.Category,
			Pattern:     re,
			Replacement: p.Replacement,
		})
	}
	return userRules, nil
}

func validateMaximumAvailability(level RedactionLevel, maximumAvailable bool) error {
	// Maximum requires code-aware (tree-sitter) AST anonymization, which is a CGo
	// dependency. In a binary built without cgo (MaximumAvailable == false) it is
	// NOT linked, so fail fast at construction with an actionable error rather
	// than silently applying weaker redaction. This guard covers EVERY Maximum
	// entry point because NewRedactor is the single construction site: the
	// `--redaction maximum` CLI flag (cmd/peasant/cmd_redact.go, cmd_push.go) AND
	// the config-driven push/harvest/kickstart path (cfg.Redaction.Level).
	if level == Maximum && !maximumAvailable {
		return &actionableError{
			what:  "maximum redaction is unavailable in this binary",
			why:   "maximum redaction requires code-aware tree-sitter anonymization, but this binary was built without cgo",
			where: "redact.validateMaximumAvailability",
			when:  "NewRedactor checked runtime capabilities before constructing a maximum-level redactor",
			means: "no redactor was created because silently falling back could leak code identifiers",
			fix:   "use standard redaction in a cgo-free build, or rebuild with cgo using nix develop or make build",
		}
	}
	return nil
}

// buildXDGRules generates path redaction rules for non-standard XDG base directories.
// For each non-empty XDG path that is NOT under /home/ or /Users/ (which are already
// covered by the built-in unix_home_path rule), a rule is generated to redact the
// username segment.
//
// Example: XDG_DATA_HOME=/data/alice/share → generates rule matching /data/{user}/
func buildXDGRules(xdg XDGPaths) []Rule {
	var rules []Rule
	for _, p := range []struct {
		path string
		id   string
	}{
		{xdg.DataHome, "xdg_data_home"},
		{xdg.ConfigHome, "xdg_config_home"},
		{xdg.StateHome, "xdg_state_home"},
	} {
		if p.path == "" {
			continue
		}
		// Skip paths under /home/ or /Users/ — already covered by built-in rules.
		if strings.HasPrefix(p.path, "/home/") || strings.HasPrefix(p.path, "/Users/") {
			continue
		}
		// Extract the username: for /data/alice/share, the username is "alice".
		// We find it by extracting the segment after the first / that looks like a user dir.
		username, prefix := extractXDGUsername(p.path)
		if username == "" || prefix == "" {
			continue
		}
		// Build a regex that matches the prefix + username.
		escapedPrefix := regexp.QuoteMeta(prefix)
		re, err := regexp.Compile(escapedPrefix + regexp.QuoteMeta(username))
		if err != nil {
			continue // skip malformed paths silently
		}
		rules = append(rules, Rule{
			ID:          p.id,
			Category:    CategoryPaths,
			Pattern:     re,
			Replacement: prefix + "<USER>",
		})
	}
	return rules
}

// extractXDGUsername extracts a username from a non-standard XDG path.
// For /data/alice/share, returns ("alice", "/data/").
// For /opt/users/alice/config, returns ("alice", "/opt/users/").
// Returns ("","") if no username segment can be identified.
func extractXDGUsername(path string) (username, prefix string) {
	// Clean the path and split into segments.
	clean := filepath.Clean(path)
	parts := strings.Split(clean, "/")
	// Skip empty first part (from leading /).
	// We need at least /base/user/something → 3+ non-empty segments.
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if len(nonEmpty) < 2 {
		return "", ""
	}
	// Heuristic: the second segment is the username.
	// /data/alice/share → segments = [data, alice, share] → user = alice
	username = nonEmpty[1]
	prefix = "/" + nonEmpty[0] + "/"
	return username, prefix
}

// Compile-time guard: DefaultRedactor must implement Redactor.
var _ Redactor = (*DefaultRedactor)(nil)

// isActiveRule reports whether a rule should be applied at the current level.
// A rule-specific minimum overrides the category default without changing the
// rule's semantic category.
func (r *DefaultRedactor) isActiveRule(rule Rule) bool {
	minimum, ok := effectiveMinimumLevel(rule)
	if !ok {
		return true
	}
	return r.level.Ord() >= minimum.Ord()
}

func effectiveMinimumLevel(rule Rule) (RedactionLevel, bool) {
	categoryMinimum, ok := categoryMinimumLevel(rule.Category)
	if !ok {
		return "", false
	}
	if rule.MinimumLevel == "" {
		return categoryMinimum, true
	}
	if !rule.MinimumLevel.IsValid() || rule.MinimumLevel.Ord() < categoryMinimum.Ord() {
		return "", false
	}
	return rule.MinimumLevel, true
}

func categoryMinimumLevel(category Category) (RedactionLevel, bool) {
	switch category {
	case CategorySecrets, CategoryPaths:
		return Minimal, true
	case CategoryPII, CategoryProject:
		return Standard, true
	default:
		return "", false
	}
}

func validateRuleActivationMetadata(rules []Rule) error {
	for _, rule := range rules {
		categoryMinimum, ok := categoryMinimumLevel(rule.Category)
		if !ok {
			return &actionableError{
				what:  fmt.Sprintf("built-in redaction rule %q has invalid category %q", rule.ID, rule.Category),
				why:   "rule activation requires one of the canonical semantic categories",
				where: "redact.validateRuleActivationMetadata",
				when:  "NewRedactor validated built-in rule metadata before scanning content",
				means: "the rule cannot be classified safely, so no redactor was created",
				fix:   "assign the rule to secrets, pii, paths, or project",
			}
		}
		if rule.MinimumLevel == "" {
			continue
		}
		if !rule.MinimumLevel.IsValid() {
			return &actionableError{
				what:  fmt.Sprintf("built-in redaction rule %q has invalid minimum level %q", rule.ID, rule.MinimumLevel),
				why:   "MinimumLevel accepts only minimal, standard, maximum, or empty inheritance",
				where: "redact.validateRuleActivationMetadata",
				when:  "NewRedactor validated built-in rule metadata before scanning content",
				means: "the rule might otherwise be silently disabled, so no redactor was created",
				fix:   fmt.Sprintf("set MinimumLevel to a valid RedactionLevel or leave it empty to inherit %q", categoryMinimum),
			}
		}
		if rule.MinimumLevel.Ord() < categoryMinimum.Ord() {
			return &actionableError{
				what:  fmt.Sprintf("built-in redaction rule %q sets minimum level %q below its %q category default %q", rule.ID, rule.MinimumLevel, rule.Category, categoryMinimum),
				why:   "a per-rule override may make activation stricter, but may not weaken the category default",
				where: "redact.validateRuleActivationMetadata",
				when:  "NewRedactor validated built-in rule metadata before scanning content",
				means: "the override would weaken the category's privacy policy, so no redactor was created",
				fix:   fmt.Sprintf("remove MinimumLevel to inherit %q or choose a stricter level", categoryMinimum),
			}
		}
	}
	return nil
}

// recordRedaction updates the report under the mutex.
func (r *DefaultRedactor) recordRedaction(ruleID string, cat Category, count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.report.TotalRedactions += count
	r.report.Counts[ruleID] += count

	// Track unique categories via map for O(1) membership test.
	catStr := string(cat)
	if !r.categories[catStr] {
		r.categories[catStr] = true
		r.report.Categories = append(r.report.Categories, catStr)
	}
}

// categoryForRule looks up the Category for a given rule ID.
// It searches built-in Rules first, then userRules.
// Returns CategorySecrets as a safe default if the rule ID is not found.
// This method reads r.userRules (set at construction, read-only after init) without locking,
// which is safe because userRules is never mutated after NewRedactor returns.
func (r *DefaultRedactor) categoryForRule(ruleID string) Category {
	for _, rule := range Rules {
		if rule.ID == ruleID {
			return rule.Category
		}
	}
	for _, rule := range r.userRules {
		if rule.ID == ruleID {
			return rule.Category
		}
	}
	return CategorySecrets // safe default: fail towards more redaction
}

// applyAllRules applies ALL rules (all categories) to text, used in fail-closed
// recovery. Rules that explicitly require Maximum run first so a narrow,
// high-protection match can consume its full span before a broader rule matches
// a prefix. In particular, an SCP-style git remote must become <PROJECT_URL>,
// not <EMAIL> followed by its unredacted repository path.
//
// FilterFn is intentionally not called here. This function is the panic
// recovery path, and the filter itself may have caused the panic.
func applyAllRules(input string) string {
	out := input
	for _, rule := range Rules {
		if rule.MinimumLevel != Maximum {
			continue
		}
		out = applyRule(rule, out)
	}
	for _, rule := range Rules {
		if rule.MinimumLevel == Maximum {
			continue
		}
		out = applyRule(rule, out)
	}
	return out
}

// applyRule replaces all matches of rule.Pattern with rule.Replacement.
// It handles back-reference syntax (${1}, ${2}, etc.) used by path and sentinel-preserving rules.
// A value rule with a recovery template (see valueRule in detect.go) uses that
// template, which keeps the name in front of the value.
// Rules with nil Pattern are silently skipped.
func applyRule(rule Rule, s string) string {
	if rule.Pattern == nil {
		return s
	}
	replacement := rule.Replacement
	if value, ok := valueRules[rule.Pattern]; ok && value.recovery != "" {
		replacement = value.recovery
	}
	if strings.Contains(replacement, "$") {
		// Use ReplaceAllString which supports $1 / ${1} / ${2} back-references.
		return rule.Pattern.ReplaceAllString(s, replacement)
	}
	return rule.Pattern.ReplaceAllLiteralString(s, replacement)
}

// maskCodeBlocks replaces fenced code blocks with <CODE_BLOCK> as a last-resort
// panic-recovery measure. Normal Standard and Minimal processing never masks code.
// The pattern handles:
//   - Standard fences (```)
//   - Indented fences (leading spaces or tabs before backticks)
//   - Longer fences (4+ backticks) used to nest inner fences
//
// Note: Go's regexp (RE2) does not support backreferences, so the closing fence
// is matched by the same minimum-backtick class (`{3,}) rather than by exact
// repetition count. This correctly handles the common cases and does not produce
// false positives for prose text.
//
// The leading newline (before the opening fence) is included in the match so
// that surrounding text is joined cleanly after replacement.
//
// This prevents false positives from code samples in the redaction pipeline.
var codeBlockPattern = regexp.MustCompile("(?s)\\n[ \\t]*`{3,}[^\\n]*\\n.*?\\n[ \\t]*`{3,}[ \\t]*(?:\\n|$)")

func maskCodeBlocks(s string) string {
	return codeBlockPattern.ReplaceAllLiteralString(s, "<CODE_BLOCK>")
}

// RedactText applies the redaction pipeline to plain text:
//  1. AST anonymization at Maximum; lower levels preserve code for rule scanning
//  2. Level-gated regex rules: built-ins use category defaults plus optional
//     per-rule minimums; user-defined rules inherit their category default
//  3. Entropy detection (Maximum only)
//  4. Residue scan when opted in via WithResidue(true) (disabled by default;
//     advisory — appends to Report() without modifying content)
//
// Thread-safe. Fail-closed: panics are recovered and maximum-level rules are applied.
//
// input must be valid UTF-8; see the package input contract.
func (r *DefaultRedactor) RedactText(input string) (output string) {
	return r.redactText(input, nil)
}

func (r *DefaultRedactor) redactText(input string, call *observationCall) (output string) {
	output, err := r.redactTextChecked(input, call)
	if err != nil {
		r.recordInputRefusal(err)
		if call != nil {
			call.failed(DiagnosticInputRefused)
		}
		return "<REDACTED>"
	}
	return output
}

// RedactTextChecked returns no output on a size or ambiguous-split refusal.
// Callers must not publish their original input when an error is returned.
func (r *DefaultRedactor) RedactTextChecked(input string) (string, error) {
	return r.redactTextChecked(input, nil)
}

func (r *DefaultRedactor) redactTextChecked(input string, call *observationCall) (output string, err error) {
	return r.redactTextCheckedAdmitted(input, call, nil)
}

// redactTextAdmitted is redactText with the batched prefilter's admission set
// for input. A nil admission scans every active rule.
func (r *DefaultRedactor) redactTextAdmitted(input string, call *observationCall, admit ruleAdmission) (output string) {
	output, err := r.redactTextCheckedAdmitted(input, call, admit)
	if err != nil {
		r.recordInputRefusal(err)
		if call != nil {
			call.failed(DiagnosticInputRefused)
		}
		return "<REDACTED>"
	}
	return output
}

// redactTextCheckedAdmitted is redactTextChecked with the batched prefilter's
// admission set for input.
func (r *DefaultRedactor) redactTextCheckedAdmitted(input string, call *observationCall, admit ruleAdmission) (output string, err error) {
	if err := r.inputPolicy().check(len(input)); err != nil {
		if r.residueEnabled {
			r.recordResidueError()
		}
		return "", err
	}
	defer func() {
		if rec := recover(); rec != nil {
			if r.residueEnabled {
				// No mutex is held here (detectChecked locks only to assign lastMatches
				// and recordRedaction unlocks via defer), so updating ScanStatus cannot
				// deadlock. Panic skips residue scanning, so record ScanStatus = error.
				r.recordResidueError()
			}
			// Fail-closed: apply maximum redaction as fallback.
			// Redaction counts are intentionally NOT tracked here: the panic may
			// have occurred while r.mu was held (e.g. inside recordRedaction),
			// so acquiring the mutex again would deadlock. Accepting the count
			// gap is safer than risking a second panic or deadlock.
			fallback := maskCodeBlocks(input)
			fallback = applyAllRules(fallback)
			// Apply user rules in fail-closed path. userRules is set at construction
			// and never mutated, so reading it without the mutex is safe.
			for _, rule := range r.userRules {
				fallback = applyRule(rule, fallback)
			}
			fallback = detectEntropyInWords(fallback)
			output = fallback
			if call != nil {
				call.failed(DiagnosticEngineRecovered)
			}
		}
	}()

	// Step 1: Code block handling.
	// At Maximum: AST anonymization (replaces identifiers, preserves structure).
	// At Standard/Minimal, leave code intact so rules can redact recognized values.
	var out string
	if r.level == Maximum && r.astAnonymizer != nil {
		out = anonymizeCodeBlocks(r.astAnonymizer, input)
	} else {
		out = input
	}

	// Step 2: Level-gated regex rules with post-match filtering.
	// Uses Detect→Redact pipeline. Detect() applies FilterFn per-rule.
	// Note: Detect() also stores matches in r.lastMatches (last-call-only semantics),
	// so after RedactText returns, Report().Matches contains the filtered matches.
	// This is a documented behavioral change from v3: previously Report().Matches
	// was only populated by explicit Detect() calls; now RedactText also records
	// the filtered matches it used.
	stepMatches, err := r.detectCheckedAdmitted(out, call, admit)
	if err != nil {
		if r.residueEnabled {
			r.recordResidueError()
		}
		return "", err
	}
	if len(stepMatches) > 0 {
		out = r.Redact(out, stepMatches)
		// Record redaction counts per rule.
		counts := make(map[string]int)
		for _, m := range stepMatches {
			counts[m.Rule]++
		}
		for ruleID, count := range counts {
			cat := r.categoryForRule(ruleID)
			r.recordRedaction(ruleID, cat, count)
		}
	}

	if r.level == Maximum {
		out = detectEntropyInWords(out)
	}

	// Residue scan: opt-in only via WithResidue(true); advisory, never modifies content.
	if r.residueEnabled && r.residueDetector != nil {
		var warnings []ResidueWarning
		if detector, ok := r.residueDetector.(*DefaultResidueDetector); ok {
			warnings, err = detector.scanChecked(out)
		} else {
			warnings = r.residueDetector.Scan(out)
		}
		if err != nil {
			r.recordResidueError()
			return "", err
		}
		r.recordResidueWarnings(warnings)
	}

	return out, nil
}

// RedactJSON recursively descends through a JSON-decoded value and redacts strings.
// A string under an object key that names a secret (see key_name_rules.go), and
// a private member of a JSON Web Key (see credential_context_rules.go), is
// replaced whole. A string under a key that names a header is redacted as the
// value of that header. Every other string goes through RedactText.
//
// Only a string directly under the key is read by its key. A list under a
// secret key ({"tokens": ["...", "..."]}) is walked, and each string in it goes
// through RedactText like any other.
// Supported types: string, []any, map[string]any, json.Number. Other types pass through unchanged.
// json.Number is returned as-is: integers > 2^53 decoded via UseNumber() retain full precision.
//
// String values must be valid UTF-8; see the package input contract.
func (r *DefaultRedactor) RedactJSON(value any) any {
	return r.redactJSON(value, nil)
}

// RedactJSONChecked recursively redacts string values and returns no value if
// any leaf is refused. The caller must discard the original on error.
func (r *DefaultRedactor) RedactJSONChecked(value any) (any, error) {
	result, err := r.walkJSON(value, nil, true)
	if err != nil {
		if r.residueEnabled {
			r.recordResidueError()
		}
		return nil, err
	}
	r.markResidueScanRanIfUnset()
	return result, nil
}

func (r *DefaultRedactor) redactJSON(value any, call *observationCall) any {
	output, err := r.walkJSON(value, call, false)
	if err == nil {
		r.markResidueScanRanIfUnset()
	} else if r.residueEnabled {
		r.recordResidueError()
	}
	return output
}

func (r *DefaultRedactor) walkJSON(value any, call *observationCall, checked bool) (any, error) {
	return r.walkJSONBatch(value, call, checked, r.jsonBatch(value))
}

// walkJSONBatch is walkJSON with the batched prefilter's admission set for the
// string leaves of value. A nil batch admits every rule for every leaf, which is
// what a value with no batchable leaf, or a redactor at Maximum, uses.
func (r *DefaultRedactor) walkJSONBatch(value any, call *observationCall, checked bool, batch stringBatch) (any, error) {
	switch v := value.(type) {
	case string:
		admit := batch.admission(v)
		if checked {
			return r.redactTextChildCheckedAdmitted(v, call, admit)
		}
		return r.redactTextChildAdmitted(v, call, admit), nil
	case json.Number:
		return value, nil
	case []any:
		result := make([]any, len(v))
		for i, elem := range v {
			redacted, err := r.walkJSONBatch(elem, call, checked, batch)
			if err != nil {
				return nil, err
			}
			result[i] = redacted
		}
		return result, nil
	case map[string]any:
		result := make(map[string]any, len(v))
		object := jsonObjectKind(v)
		for key, val := range v {
			if text, ok := val.(string); ok {
				if rule, placeholder := r.wholeValueRule(object, key, text); rule != nil {
					result[key] = placeholder
					r.recordRedaction(rule.ID, rule.Category, 1)
					r.observeWholeValue(call, rule.ID)
					continue
				}
				if isHeaderValueKey(key) {
					if checked {
						redacted, err := r.redactHeaderValueChecked(key, text, call)
						if err != nil {
							return nil, err
						}
						result[key] = redacted
					} else {
						result[key] = r.redactHeaderValue(key, text, call)
					}
					continue
				}
			}
			redacted, err := r.walkJSONBatch(val, call, checked, batch)
			if err != nil {
				return nil, err
			}
			result[key] = redacted
		}
		return result, nil
	default:
		return value, nil
	}
}

// jsonObjectFacts are the facts about one JSON object that decide how the
// string values under its keys are read.
type jsonObjectFacts struct {
	// webKey: the object carries a key-type member, so it is a JSON Web Key.
	webKey bool
	// sampledToken: the object carries a log probability, so its "token"
	// member is a piece of model output, not a credential.
	sampledToken bool
}

// logProbabilityMember marks an entry of a model's token-probability list,
// and sampledTokenMember is the member of that entry that holds the text.
const (
	logProbabilityMember = "logprob"
	sampledTokenMember   = "token"
)

func jsonObjectKind(object map[string]any) jsonObjectFacts {
	_, webKey := object[jwkKeyTypeMember]
	_, sampledToken := object[logProbabilityMember]
	return jsonObjectFacts{webKey: webKey, sampledToken: sampledToken}
}

// wholeValueRule returns the rule that replaces the string value of an object
// key whole, and the placeholder it leaves: a private member of a JSON Web
// Key, or a value under a key that names a secret. It returns nil when no rule
// does. The rule must be active at the configured level.
//
// Both rules apply the test of their text form ("key": "value") to the key and
// the value. The two forms differ in three ways, each because a decoded object
// says more, or less, than a line of text:
//
//   - The "token" of a log-probability entry is left alone. Text has no object
//     to look for the "logprob" member in.
//   - A value that a format rule matches whole goes to RedactText, which sees
//     the value without its key. A rule that needs context beside the value,
//     as aws_secret_key does, then finds none, and the value is replaced by
//     the key-name placeholder instead of that rule's.
//   - The value is known whole, so space around it is not part of it.
func (r *DefaultRedactor) wholeValueRule(object jsonObjectFacts, key, value string) (rule *Rule, placeholder string) {
	var ruleID string
	switch {
	case object.webKey && isJWKPrivateMember(key, value):
		ruleID, placeholder = jwkPrivateMemberRuleID, jwkPrivateMemberPlaceholder
	case object.sampledToken && key == sampledTokenMember:
		return nil, ""
	case secretValueUnderKey(key, value):
		ruleID, placeholder = keyNameSecretRuleID, keyNameSecretPlaceholder
	default:
		return nil, ""
	}
	rule = findRuleByID(ruleID)
	if rule == nil || !r.isActiveRule(*rule) {
		return nil, ""
	}
	if ruleID == keyNameSecretRuleID && r.matchesWhole(value) {
		return nil, ""
	}
	return rule, placeholder
}

// matchesWhole reports whether one active rule matches all of value. RedactJSON
// then leaves the value to RedactText, so the output keeps that rule's
// placeholder: {"token": "<GITHUB_PAT>"}, not {"token": "<SECRET>"}.
func (r *DefaultRedactor) matchesWhole(value string) bool {
	matches := r.scan(value, nil)
	return len(matches) > 0 && matches[0].Offset == 0 && matches[0].Length == len(value)
}

// redactHeaderValue redacts the string under an object key that names a header
// (see headerValueKeys). The rules for these headers match the header name and
// the value together, so the value is redacted once, as the line "Name: value",
// and the name is taken off the result. Every other rule sees the value in the
// same pass.
//
// A rule may replace the name with the value (basic_auth) or take the space
// after the colon (artifactory_api_token). What is left of the name is then
// shorter than the name, and the rest of the line, placeholder first, is the
// redacted value.
func (r *DefaultRedactor) redactHeaderValue(key, value string, call *observationCall) string {
	name := key + ": "
	line := r.redactTextChild(name+value, call)
	kept := 0
	for kept < len(name) && kept < len(line) && line[kept] == name[kept] {
		kept++
	}
	return line[kept:]
}

// redactHeaderValueChecked is redactHeaderValue with the input policy's
// refusal error returned to the caller.
func (r *DefaultRedactor) redactHeaderValueChecked(key, value string, call *observationCall) (string, error) {
	name := key + ": "
	line, err := r.redactTextChildChecked(name+value, call)
	if err != nil {
		return "", err
	}
	kept := 0
	for kept < len(name) && kept < len(line) && line[kept] == name[kept] {
		kept++
	}
	return line[kept:], nil
}

// privateMetadata holds the path-bearing values of one session's metadata.
// Each value describes a location on the owner's machine in its own way, so the
// redaction stage derives its replacements from all of them instead of
// generalizing from one. Copied verbatim; nothing is parsed here.
type privateMetadata struct {
	cwd         string // working directory from the original metadata
	projectPath string // project root recorded for the session
	sourcePath  string // transcript file the session was read from
	projectName string // project slug: the project path written with dashes
	hostSlug    string // machine name followed by the working directory written with dashes
}

// extractPrivateMetadata copies the path-bearing values out of metadata.
// Pure function — no receiver needed.
func extractPrivateMetadata(meta *schema.UnifiedMetadata) privateMetadata {
	return privateMetadata{
		cwd:         meta.CWD,
		projectPath: meta.Project.FilePath,
		sourcePath:  meta.Source.FilePath,
		projectName: meta.Project.Name,
		hostSlug:    string(meta.HostSlug),
	}
}

// homeFolderPrefix returns the home folder that roots a literal path, ending
// with a separator. A path that IS the home folder gives the same answer as one
// below it, so the account name is recognized either way.
//
//	"/home/alice/.claude/projects/x" → "/home/alice/"
//	"/home/jean-luc/dev/app"         → "/home/jean-luc/"
//	"/home/alice"                    → "/home/alice/"
//	"/var/lib/peasant/session.jsonl" → ""
func homeFolderPrefix(path string) string {
	for _, base := range []string{"/home/", "/Users/"} {
		if !strings.HasPrefix(path, base) {
			continue
		}
		account := path[len(base):]
		if cut := strings.Index(account, "/"); cut > 0 {
			return base + account[:cut] + "/"
		} else if cut < 0 && account != "" {
			return base + account + "/"
		}
	}
	return ""
}

const (
	// privatePathPlaceholder stands for everything above the project folder in
	// a redacted path: the account name and every folder that leads to it.
	privatePathPlaceholder = "<PATH>"
	// legacyUserPlaceholder is the account-name placeholder written by an
	// earlier rule set. Values stored then still carry it, so redaction
	// converges those on the current canonical form instead of leaving two
	// shapes in one collection.
	legacyUserPlaceholder = "<USER>"
)

// privateReplacement is one literal prefix and the text that replaces it. The
// replacement is not always the same placeholder: a Windows path keeps its
// volume letter, so each prefix carries the output it produces.
type privateReplacement struct {
	old string
	new string
}

// pathSeparators are the three ways one location is written in recorded
// metadata: a literal path, a Claude project slug, and a Peasant host slug.
var pathSeparators = [...]string{"/", "-", "--"}

// prefixChain returns the owner-owned prefixes inside value, longest first: the
// whole chain of folders above the last segment, and the home folder itself.
// start and homeEnd bound the home folder inside value, which lets one helper
// serve a literal path (the home folder starts the value) and a slug (a machine
// name can precede it). Every returned prefix ends with a separator.
func prefixChain(value string, start, homeEnd int, separator string) []string {
	home := value[start:homeEnd]
	trimmed := strings.TrimSuffix(value, separator)
	if cut := strings.LastIndex(trimmed, separator); cut >= 0 && cut+len(separator) > homeEnd {
		return []string{value[start : cut+len(separator)], home}
	}
	return []string{home}
}

// unixPathReplacements returns the replacements for one recorded path rooted in
// a home folder, in all three separator forms.
//
//	"/home/alice/dev/monorepo" → "/home/alice/dev/" and "/home/alice/" → "/<PATH>/"
//	                             "-home-alice-dev-" and "-home-alice-" → "-<PATH>-"
func unixPathReplacements(value string) []privateReplacement {
	home := homeFolderPrefix(value)
	if home == "" {
		return nil
	}
	var out []privateReplacement
	prefixes := []string{}
	if strings.HasPrefix(value, home) {
		prefixes = prefixChain(value, 0, len(home), "/")
	}
	for _, prefix := range prefixes {
		for _, separator := range pathSeparators {
			out = append(out, privateReplacement{
				old: strings.ReplaceAll(prefix, "/", separator),
				new: separator + privatePathPlaceholder + separator,
			})
		}
	}
	// The home folder with nothing below it: a session run straight from the
	// home folder records that path, and its slug forms carry the account name
	// with no folder after it. Offered last, so it is only reached where no
	// longer prefix of the same location matches.
	bare := strings.TrimSuffix(home, "/")
	for _, separator := range pathSeparators {
		out = append(out, privateReplacement{
			old: strings.ReplaceAll(bare, "/", separator),
			new: separator + privatePathPlaceholder,
		})
	}
	return out
}

// windowsHomeFolder returns the home folder of a recorded Windows path and the
// separator it is written with, or empty strings when value is not one.
//
//	`C:\Users\alice\dev\app` → `C:\Users\alice\`, `\`
func windowsHomeFolder(value string) (string, string) {
	const users = "users"
	if len(value) < 4 || value[1] != ':' {
		return "", ""
	}
	separator := value[2:3]
	if separator != `\` && separator != "/" {
		return "", ""
	}
	rest := value[3:]
	if len(rest) <= len(users) || !strings.EqualFold(rest[:len(users)], users) || rest[len(users):len(users)+1] != separator {
		return "", ""
	}
	account := rest[len(users)+1:]
	cut := strings.Index(account, separator)
	if cut < 0 && account != "" {
		return value + separator, separator
	}
	if cut < 1 {
		return "", ""
	}
	return value[:3+len(users)+1+cut+1], separator
}

// windowsPathReplacements returns the replacements for one recorded Windows
// path. The volume letter survives, matching the form a redacted title uses.
//
//	`C:\Users\alice\dev\app` → `C:\Users\alice\dev\` → `C:\<PATH>\`
func windowsPathReplacements(value string) []privateReplacement {
	home, separator := windowsHomeFolder(value)
	if home == "" {
		return nil
	}
	replacement := value[:2] + separator + privatePathPlaceholder + separator
	var out []privateReplacement
	if strings.HasPrefix(value, home) {
		for _, prefix := range prefixChain(value, 0, len(home), separator) {
			out = append(out, privateReplacement{old: prefix, new: replacement})
		}
	}
	out = append(out, privateReplacement{
		old: strings.TrimSuffix(home, separator),
		new: value[:2] + separator + privatePathPlaceholder,
	})
	return out
}

// slugFieldShape says how much of a value has to look like a location written
// with dashes before it is read as one. The field decides, not the account name
// inside it: an account the session never recorded a path for is exactly the
// case where nothing else would redact the slug.
type slugFieldShape string

const (
	// slugAnywhere fits a field that is a location by construction. A host slug
	// is a machine name followed by a location written with dashes, so a marker
	// anywhere in it names folders.
	slugAnywhere slugFieldShape = "anywhere"
	// slugWholeValue fits a free-form name that is a location only when the
	// whole value is one, meaning it starts with the marker. An ordinary name
	// can carry a "home" segment part way through ("some-home-page-widget",
	// "the-go-home-early-feature") and must be left alone.
	slugWholeValue slugFieldShape = "whole-value"
)

// slugReplacements returns the replacements for a value that carries a location
// written with dashes: a project slug, or a machine name followed by one.
//
//	"laptop--home--alice--work--acme--app" → "laptop--<PATH>--app"
//	"-home-alice-work-acme-app"            → "-<PATH>-app"
func slugReplacements(value string, shape slugFieldShape) []privateReplacement {
	for _, separator := range []string{"--", "-"} {
		for _, base := range []string{"home", "Users"} {
			marker := separator + base + separator
			start := strings.Index(value, marker)
			if start < 0 {
				continue
			}
			if shape == slugWholeValue && start != 0 {
				continue
			}
			rest := value[start+len(marker):]
			cut := strings.Index(rest, separator)
			if cut == 0 || rest == "" {
				continue
			}
			if cut < 0 {
				// The marker and the account name with no folder after them: a
				// session run straight from the home folder. The account name
				// alone is still the owner, so it goes too.
				return []privateReplacement{{
					old: value[start:],
					new: separator + privatePathPlaceholder,
				}}
			}
			homeEnd := start + len(marker) + cut + len(separator)
			var out []privateReplacement
			for _, prefix := range prefixChain(value, start, homeEnd, separator) {
				out = append(out, privateReplacement{
					old: prefix,
					new: separator + privatePathPlaceholder + separator,
				})
			}
			return out
		}
	}
	return nil
}

// buildPrivateReplacer creates a strings.Replacer that replaces the whole
// owner-owned prefix of a location across all three separator formats: literal
// path separator (/), Claude single-dash (-), and Peasant double-dash (--).
//
// Everything above the last folder collapses into one placeholder, so the
// account name and the folders that lead to the project never survive:
//
//	"/home/alice/dev/"        → "/<PATH>/"
//	"-home-alice-dev-"        → "-<PATH>-"
//	"--home--alice--dev--"    → "--<PATH>--"
//
// The prefixes come from EVERY value the session records — the working
// directory, the project root, the transcript file, the project slug and the
// host slug — not from one of them. A slug is read by the shape of the field
// that holds it, never by whether its account name appears in one of the paths:
// a slug whose account matches nothing recorded is precisely the case no other
// prefix can cover. One session can record locations of
// different shapes: a harness started in a subpackage of a monorepo, a project
// root outside the working directory, a host slug naming a folder chain none of
// the paths name, or two values written with different home conventions. A
// prefix derived from one value would not match the others, and the shorter
// home-folder prefix would then leave every folder between the home folder and
// the project exposed. Longer prefixes are offered first, because
// strings.Replacer resolves a position by list order and a shorter prefix of
// the same location would otherwise win.
//
// Values stored by an earlier rule set carry the two-placeholder form
// ({sep}home{sep}<USER>{sep}<PATH>{sep}). They converge on the same canonical
// output, so a re-redacted stored value and a freshly redacted one agree. The
// canonical output itself matches no pattern, so replacement is idempotent.
func buildPrivateReplacer(id privateMetadata) *strings.Replacer {
	var pairs []privateReplacement
	for _, value := range []string{id.cwd, id.projectPath, id.sourcePath} {
		pairs = append(pairs, unixPathReplacements(value)...)
		pairs = append(pairs, windowsPathReplacements(value)...)
	}
	pairs = append(pairs, slugReplacements(id.hostSlug, slugAnywhere)...)
	pairs = append(pairs, slugReplacements(id.projectName, slugWholeValue)...)
	if len(pairs) == 0 {
		return strings.NewReplacer() // no-op
	}

	// Values stored by an earlier rule set converge on the same output. The
	// account name is already erased in these, so both prefix bases apply
	// whatever convention the current owner's machine uses.
	for _, separator := range pathSeparators {
		canonical := separator + privatePathPlaceholder + separator
		for _, legacyBase := range []string{"home", "Users"} {
			pairs = append(pairs,
				privateReplacement{separator + legacyBase + separator + legacyUserPlaceholder + separator + privatePathPlaceholder + separator, canonical},
				privateReplacement{separator + legacyBase + separator + legacyUserPlaceholder + separator, canonical},
			)
		}
	}

	seen := make(map[string]struct{}, len(pairs))
	unique := pairs[:0]
	for _, pair := range pairs {
		if _, duplicate := seen[pair.old]; duplicate {
			continue
		}
		seen[pair.old] = struct{}{}
		unique = append(unique, pair)
	}
	// Longest first: strings.Replacer resolves a position by list order, so a
	// prefix contained in a longer one must never be offered before it.
	slices.SortStableFunc(unique, func(a, b privateReplacement) int { return len(b.old) - len(a.old) })

	oldNew := make([]string, 0, 2*len(unique))
	for _, pair := range unique {
		oldNew = append(oldNew, pair.old, pair.new)
	}
	return strings.NewReplacer(oldNew...)
}

// RedactMetadata returns a deep copy of meta with sensitive fields redacted.
// The original meta pointer is never mutated.
//
// Redaction is applied in two stages:
//  1. redactPrivatePaths — context-aware slug/path replacement using extracted identifiers
//  2. redactAllFields — standard RedactText on all sensitive fields (secrets, PII, remaining paths)
//
// Fields redacted: Source.FilePath, CWD, HostSlug, Git.Remote/Branch/Worktree/Tracking,
// Project.FilePath/Name, Diagnostics.Warnings[i].Location/Message.
//
// Sensitive string fields must be valid UTF-8; see the package input contract.
func (r *DefaultRedactor) RedactMetadata(meta *schema.UnifiedMetadata) *schema.UnifiedMetadata {
	return r.redactMetadata(meta, nil)
}

func (r *DefaultRedactor) redactMetadata(meta *schema.UnifiedMetadata, call *observationCall) *schema.UnifiedMetadata {
	if meta == nil {
		return nil
	}

	// Deep copy: start with a struct copy (value semantics for non-pointer fields).
	redacted := *meta

	identifiers := extractPrivateMetadata(meta)
	redactPrivatePaths(&redacted, identifiers)
	r.redactAllFields(&redacted, meta, call)

	return &redacted
}

// redactPrivatePaths applies context-aware path and slug redaction to the metadata copy.
// It builds one replacer from every path the session recorded, covering all three
// separator formats (/, -, --), and applies it to the path-bearing fields. When the
// session recorded no home-rooted path the replacer is a no-op.
// Free function — no receiver needed.
func redactPrivatePaths(redacted *schema.UnifiedMetadata, id privateMetadata) {
	replacer := buildPrivateReplacer(id)
	redacted.Source.FilePath = replacer.Replace(redacted.Source.FilePath)
	redacted.Project.FilePath = replacer.Replace(redacted.Project.FilePath)
	redacted.Project.Name = replacer.Replace(redacted.Project.Name)
	redacted.HostSlug = schema.HostSlug(replacer.Replace(string(redacted.HostSlug)))
	redacted.CWD = replacer.Replace(redacted.CWD)
}

// redactAllFields applies r.RedactText() to all sensitive fields of the metadata copy.
// Deep-copies pointer fields (Git) and slice fields (Diagnostics, Subagents) from
// the original to avoid aliasing.
func (r *DefaultRedactor) redactAllFields(redacted *schema.UnifiedMetadata, original *schema.UnifiedMetadata, call *observationCall) {
	// Source and CWD.
	redacted.Source.FilePath = r.redactTextChild(redacted.Source.FilePath, call)
	redacted.CWD = r.redactTextChild(redacted.CWD, call)

	// HostSlug — RedactText for any remaining patterns.
	redacted.HostSlug = schema.HostSlug(r.redactTextChild(string(redacted.HostSlug), call))

	// Git (nullable pointer fields — copy the pointed-to string if non-nil).
	if original.Git.Remote != nil {
		v := r.redactTextChild(*original.Git.Remote, call)
		redacted.Git.Remote = &v
	}
	if original.Git.Branch != nil {
		v := r.redactTextChild(*original.Git.Branch, call)
		redacted.Git.Branch = &v
	}
	if original.Git.Worktree != nil {
		v := r.redactTextChild(*original.Git.Worktree, call)
		redacted.Git.Worktree = &v
	}
	if original.Git.Tracking != nil {
		v := r.redactTextChild(*original.Git.Tracking, call)
		redacted.Git.Tracking = &v
	}

	// Project.
	redacted.Project.FilePath = r.redactTextChild(redacted.Project.FilePath, call)
	redacted.Project.Name = r.redactTextChild(redacted.Project.Name, call)

	// Diagnostics — copy the slice so we don't alias the original.
	if len(original.Diagnostics.Warnings) > 0 {
		warnings := make([]schema.DiagnosticEntry, len(original.Diagnostics.Warnings))
		for i, w := range original.Diagnostics.Warnings {
			warnings[i] = schema.DiagnosticEntry{
				ErrorType:   w.ErrorType,
				Location:    r.redactTextChild(w.Location, call),
				Message:     r.redactTextChild(w.Message, call),
				Remediation: w.Remediation,
			}
		}
		redacted.Diagnostics.Warnings = warnings
	}

	// Subagents slice — shallow copy is fine (no sensitive fields in SubagentRef).
	redacted.Subagents = slices.Clone(original.Subagents)
}

// Level returns the redaction level as a string.
func (r *DefaultRedactor) Level() string {
	return r.level.String()
}

// RuleSetVersion returns the semantic version of the compiled rule set.
// Delegates to the package-level Version() function.
func (r *DefaultRedactor) RuleSetVersion() string {
	return Version()
}

func (r *DefaultRedactor) markResidueScanRanIfUnset() {
	if !r.residueEnabled {
		return
	}
	r.mu.Lock()
	if r.report.ScanStatus == "" {
		r.report.ScanStatus = ResidueScanRan
	}
	r.mu.Unlock()
}

func (r *DefaultRedactor) recordResidueError() {
	r.mu.Lock()
	r.report.ScanStatus = ResidueScanError
	r.mu.Unlock()
}

func (r *DefaultRedactor) recordResidueWarnings(warnings []ResidueWarning) {
	r.mu.Lock()
	if r.report.ScanStatus != ResidueScanError {
		r.report.ScanStatus = ResidueScanRan
	}
	if len(warnings) > 0 {
		if r.report.ResidueCounts == nil {
			r.report.ResidueCounts = make(map[string]int)
		}
		for _, w := range warnings {
			r.report.ResidueCounts[w.RuleID]++
			if len(r.report.ResidueFindings) < DefaultResidueWarningLimit {
				r.report.Warnings = append(r.report.Warnings,
					fmt.Sprintf("[residue:%s at %d] %s", w.RuleID, w.Location, w.Preview))
				r.report.ResidueFindings = append(r.report.ResidueFindings, ResidueFinding{
					RuleID: w.RuleID,
					Offset: w.Location,
				})
			} else {
				r.report.WarningsDropped++
			}
		}
	}
	r.mu.Unlock()
}

// Report returns a copy of the current RedactionReport.
// The Matches field contains the matches from the last Detect() call (last-call-only).
func (r *DefaultRedactor) Report() RedactionReport {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Return a copy so callers cannot mutate the internal state.
	counts := make(map[string]int, len(r.report.Counts))
	for k, v := range r.report.Counts {
		counts[k] = v
	}
	categories := make([]string, len(r.report.Categories))
	copy(categories, r.report.Categories)
	warnings := make([]string, len(r.report.Warnings))
	copy(warnings, r.report.Warnings)
	residueCounts := make(map[string]int, len(r.report.ResidueCounts))
	for k, v := range r.report.ResidueCounts {
		residueCounts[k] = v
	}
	residueFindings := make([]ResidueFinding, len(r.report.ResidueFindings))
	copy(residueFindings, r.report.ResidueFindings)

	// Copy lastMatches for the caller.
	var matchesCopy []Match
	if len(r.lastMatches) > 0 {
		matchesCopy = make([]Match, len(r.lastMatches))
		copy(matchesCopy, r.lastMatches)
	}

	return RedactionReport{
		TotalRedactions: r.report.TotalRedactions,
		Counts:          counts,
		Categories:      categories,
		ScanStatus:      r.report.ScanStatus,
		Warnings:        warnings,
		WarningsDropped: r.report.WarningsDropped,
		ResidueCounts:   residueCounts,
		ResidueFindings: residueFindings,
		Matches:         matchesCopy,
	}
}

// Option configures the redactor. Options are applied in order and only affect
// the specific parameter they override; all other parameters use their defaults.
type Option func(*redactorConfig)

type redactorConfig = scannerConfig

// WithResidue enables or disables post-redaction advisory residue scanning.
//
// Residue scanning defaults to false (off) so callers that do not inspect
// Report().Warnings skip the extra multi-pattern pass and detector construction
// (see peasant-labs/redact#71). Pass WithResidue(true) to compile ResidueRules,
// enable post-redaction scanning, and populate ScanStatus, Warnings,
// ResidueCounts, and ResidueFindings in Report().
func WithResidue(enabled bool) Option {
	return func(c *redactorConfig) {
		c.residueEnabled = enabled
	}
}

// WithScannerBufSize overrides the default scanner buffer sizes.
// Default: DefaultScannerInitBuf (64 KiB) and DefaultScannerMaxLine (10 MiB).
func WithScannerBufSize(initBuf, maxLine int) Option {
	return func(c *redactorConfig) {
		c.initBuf = initBuf
		c.maxLine = maxLine
	}
}

// RedactJSONLBytesOption configures the standalone RedactJSONLBytes function.
type RedactJSONLBytesOption func(*scannerConfig)

type scannerConfig struct {
	initBuf        int
	maxLine        int
	inputPolicy    MaxInputBytesPolicy
	residueEnabled bool
}

// WithRedactScannerBufSize overrides the default buffer sizes for RedactJSONLBytes.
// Default: DefaultScannerInitBuf (64 KiB) and DefaultScannerMaxLine (10 MiB).
func WithRedactScannerBufSize(initBuf, maxLine int) RedactJSONLBytesOption {
	return func(c *scannerConfig) {
		c.initBuf = initBuf
		c.maxLine = maxLine
	}
}
