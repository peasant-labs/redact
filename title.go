package redact

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/peasant-labs/schema"
)

const titleCodePointLimit = 80

// TitleContext identifies the harness and exact project root for title
// cleanup and context-aware path normalization.
type TitleContext struct {
	Harness     schema.Harness
	ProjectPath string
}

// TitleResult contains canonical title text and the ordered categories whose
// sensitive content was replaced during this call.
type TitleResult struct {
	Text       string
	Categories []CategoryString
}

// HasSensitiveContent reports whether this call replaced sensitive content.
func (r TitleResult) HasSensitiveContent() bool { return len(r.Categories) != 0 }

// TitlePipeline is an immutable, concurrency-safe baseline-Standard title
// pipeline. Runtime redactor configuration cannot extend its fixed policy.
type TitlePipeline struct {
	rules    []Rule
	patterns compiledPatterns
	scans    *patternScanner
}

// NewTitlePipeline constructs the fixed baseline-Standard title policy.
// Title input must be valid UTF-8; see the package input contract.
func NewTitlePipeline() (*TitlePipeline, error) {
	return newTitlePipelineWithEngine(selectEngine())
}

func newTitlePipelineWithEngine(e engine) (*TitlePipeline, error) {
	if err := DefaultMaxInputBytesPolicy.Validate(); err != nil {
		return nil, err
	}
	if err := validateRuleActivationMetadata(Rules); err != nil {
		return nil, &actionableError{what: "the transcript title pipeline could not be constructed", why: "the compiled baseline Standard rule metadata is invalid", where: "redact.NewTitlePipeline", when: "constructing the title pipeline before any title was processed", means: "no title can be generated or validated safely", fix: "restore valid built-in rule categories and activation levels, then construct the pipeline again", cause: err}
	}
	rules := baselineTitleRules()
	patterns, err := compileRulePatterns(e, rules, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := verifyCompiledPatterns(patterns, baselineTitleRules(), nil, nil); err != nil {
		return nil, err
	}
	return &TitlePipeline{rules: rules, patterns: patterns, scans: newPatternScanner(DefaultMaxInputBytesPolicy, e, rules, nil, nil)}, nil
}

func baselineTitleRules() []Rule {
	rules := make([]Rule, 0, len(Rules))
	for _, rule := range Rules {
		minimum, ok := effectiveMinimumLevel(rule)
		if ok && Standard.Ord() >= minimum.Ord() {
			rules = append(rules, rule)
		}
	}
	return rules
}

// Generate cleans markup owned by the supplied harness, sanitizes the result,
// and always applies generated-title whitespace trimming and length capping.
//
// Two results tell the caller to move on to the next user turn:
//
//   - An empty Text means the turn held no user prose once harness-owned markup
//     was removed. The caller must not store an empty title; it tries the next
//     user turn.
//   - An error means the turn is unusable because its recognized markup is
//     unbalanced, crossed, or nested, so cleaning cannot be proven complete. The
//     caller must not expose the raw turn text; it tries the next user turn, or
//     falls back to a generic title.
//
// GenerateFromTurns applies both rules for the caller.
// firstTurn must be valid UTF-8; see the package input contract.
func (p *TitlePipeline) Generate(firstTurn string, context TitleContext) (TitleResult, error) {
	if p == nil {
		return TitleResult{}, nilTitlePipelineError("Generate", "generating a title from the first user turn")
	}
	if firstTurn == "" {
		return TitleResult{Text: ""}, nil
	}
	if err := p.inputPolicy().check(len(firstTurn)); err != nil {
		return TitleResult{}, err
	}
	cleaned, err := cleanHarnessTitle(firstTurn, context.Harness)
	if err != nil {
		return TitleResult{}, err
	}
	return p.process(cleaned, context)
}

// Sanitize never interprets harness markup. It preserves exact input bytes when
// no sensitive rewrite occurs and the title is within the length limit; a
// sensitive or over-limit title returns its canonical rewritten or capped text.
// title must be valid UTF-8; see the package input contract.
func (p *TitlePipeline) Sanitize(title string, context TitleContext) (TitleResult, error) {
	if p == nil {
		return TitleResult{}, nilTitlePipelineError("Sanitize", "sanitizing a supplied title")
	}
	if title == "" {
		return TitleResult{Text: ""}, nil
	}
	if err := p.inputPolicy().check(len(title)); err != nil {
		return TitleResult{}, err
	}
	result, err := p.process(title, context)
	if err != nil {
		return TitleResult{}, err
	}
	if !result.HasSensitiveContent() && len([]rune(title)) <= titleCodePointLimit {
		result.Text = title
	}
	return result, nil
}

// SimpleTitle cleans harness-owned markup and caps length WITHOUT redaction.
// It does NOT remove secrets, PII, paths, or user identifiers. Its output is
// for local, trusted display only (e.g. a first-time-setup selection list) and
// MUST NOT be stored or published as a transcript title. Use Generate for any
// published title.
//
// It reports the same two "try the next user turn" outcomes as Generate: an
// empty string means the turn held no user prose once harness-owned markup was
// removed, and an error means the turn is unusable and its raw text must not be
// exposed.
func (p *TitlePipeline) SimpleTitle(firstTurn string, harness schema.Harness) (string, error) {
	if p == nil {
		return "", nilTitlePipelineError("SimpleTitle", "cleaning a first user turn for local trusted display without redaction")
	}
	if firstTurn == "" {
		return "", nil
	}
	cleaned, err := cleanHarnessTitle(firstTurn, harness)
	if err != nil {
		return "", err
	}
	return capTitle(cleaned), nil
}

// GenerateFromTurns returns the first usable generated title in turn order.
//
// It defines the turn-selection contract once, so every caller skips the same
// turns: a turn that cleans to empty text carries no user prose, and a turn that
// fails to clean is unusable. Both are skipped, and each per-turn error is
// collected in skipped so a caller can log or count it. The errors never contain
// raw turn text.
//
// It returns the first usable result with the index of the turn that produced
// it, or an empty result and index -1 when no turn is usable. A nil receiver
// returns index -1 and the shared nil-receiver diagnostic in skipped.
func (p *TitlePipeline) GenerateFromTurns(turns []string, context TitleContext) (TitleResult, int, []error) {
	if p == nil {
		return TitleResult{}, -1, []error{nilTitlePipelineError("GenerateFromTurns", "selecting the first usable title from the ordered user turns")}
	}
	var skipped []error
	for index, turn := range turns {
		result, err := p.Generate(turn, context)
		if err != nil {
			skipped = append(skipped, err)
			continue
		}
		if result.Text == "" {
			continue
		}
		return result, index, skipped
	}
	return TitleResult{}, -1, skipped
}

func nilTitlePipelineError(method, operation string) error {
	return &actionableError{what: "the transcript title pipeline receiver is nil", why: "the title method was called before NewTitlePipeline returned a usable pipeline", where: "redact.(*TitlePipeline)." + method, when: operation, means: "the title was not processed and must not be stored as safe", fix: "construct one pipeline with redact.NewTitlePipeline and inject that non-nil value before processing titles"}
}

func (p *TitlePipeline) inputPolicy() MaxInputBytesPolicy {
	if p.scans != nil {
		return p.scans.policy
	}
	return DefaultMaxInputBytesPolicy
}

func (p *TitlePipeline) process(input string, context TitleContext) (TitleResult, error) {
	pathNormalized, pathChanged := normalizeTitlePaths(input, context.ProjectPath)
	text, detected, err := redactTitleRulesChecked(pathNormalized, p.rules, p.patterns, p.scans)
	if err != nil {
		return TitleResult{}, err
	}
	if pathChanged {
		detected[CategoryStringPath] = struct{}{}
	}
	return TitleResult{Text: capTitle(text), Categories: orderedTitleCategories(detected)}, nil
}

// Harness-owned markup wrapper names. A harness injects these blocks into a
// recorded user turn: they carry command scaffolding, tool output, or system
// context, never user prose. They are exported so every consumer of a recorded
// transcript names the same markup as this package instead of repeating string
// literals.
const (
	WrapperSystemReminder     = "system-reminder"
	WrapperUserQuery          = "user_query"
	WrapperCommandName        = "command-name"
	WrapperCommandMessage     = "command-message"
	WrapperCommandArgs        = "command-args"
	WrapperLocalCommandCaveat = "local-command-caveat"
	WrapperLocalCommandStdout = "local-command-stdout"
	WrapperLocalCommandStderr = "local-command-stderr"
	WrapperTaskNotification   = "task-notification"
	WrapperTeammateMessage    = "teammate-message"
	WrapperEnvironmentContext = "environment_context"
	WrapperSystemContext      = "system-context"
	WrapperAgentMessage       = "agent-message"
	WrapperRecommendedPlugins = "recommended_plugins"
	WrapperUserAction         = "user_action"
	WrapperUserRequest        = "USER_REQUEST"
	WrapperAdditionalMetadata = "ADDITIONAL_METADATA"
	WrapperUserSettingsChange = "USER_SETTINGS_CHANGE"
)

// SkillBodyPrefix opens a skill body that a harness injects as a complete user
// turn. A turn whose trimmed text starts with this prefix carries no user prose.
const SkillBodyPrefix = "Base directory for this skill:"

// AgentMailPrefix opens the turn a harness records when another agent session
// sends this one a message. The line precedes an agent-message block; the
// whole turn carries no user prose.
const AgentMailPrefix = "Another Claude session sent a message:"

// InterruptedRequestPrefix opens the turn a harness records when the user
// interrupts a response. Both recorded variants, "[Request interrupted by
// user]" and "[Request interrupted by user for tool use]", share it, and any
// text that follows is harness scaffolding, never user prose.
const InterruptedRequestPrefix = "[Request interrupted by user"

// titleWrapperAction is the closed set of cleanup actions for one recognized
// wrapper.
type titleWrapperAction uint8

const (
	// titleWrapperDrop removes the wrapper and everything inside it.
	titleWrapperDrop titleWrapperAction = iota
	// titleWrapperUnwrap removes the wrapper tags and keeps the inner text.
	titleWrapperUnwrap
)

// titleWrapperRule pairs one recognized wrapper name with its cleanup action.
type titleWrapperRule struct {
	name   string
	action titleWrapperAction
}

// titleWrapperRules is the closed, per-harness table of wrappers the title
// pipeline cleans, in cleanup order. A wrapper absent from a listed harness
// stays literal in that harness's titles. A harness absent from BOTH this table
// and titleWholeTurnPrefixRules keeps its first turn verbatim.
var titleWrapperRules = map[schema.Harness][]titleWrapperRule{
	schema.HarnessClaudeCode: {
		{name: WrapperSystemReminder, action: titleWrapperDrop},
		{name: WrapperLocalCommandCaveat, action: titleWrapperDrop},
		{name: WrapperLocalCommandStdout, action: titleWrapperDrop},
		{name: WrapperLocalCommandStderr, action: titleWrapperDrop},
		{name: WrapperCommandName, action: titleWrapperDrop},
		{name: WrapperCommandMessage, action: titleWrapperDrop},
		{name: WrapperTaskNotification, action: titleWrapperDrop},
		{name: WrapperTeammateMessage, action: titleWrapperDrop},
		{name: WrapperEnvironmentContext, action: titleWrapperDrop},
		{name: WrapperAgentMessage, action: titleWrapperDrop},
		{name: WrapperUserQuery, action: titleWrapperUnwrap},
		{name: WrapperCommandArgs, action: titleWrapperUnwrap},
	},
	schema.HarnessCodex: {
		{name: WrapperEnvironmentContext, action: titleWrapperDrop},
		{name: WrapperRecommendedPlugins, action: titleWrapperDrop},
		{name: WrapperUserAction, action: titleWrapperDrop},
	},
	schema.HarnessOpenCode: {
		{name: WrapperSystemContext, action: titleWrapperDrop},
	},
	schema.HarnessAntigravityCLI: {
		{name: WrapperAdditionalMetadata, action: titleWrapperDrop},
		{name: WrapperUserSettingsChange, action: titleWrapperDrop},
		{name: WrapperUserRequest, action: titleWrapperUnwrap},
	},
}

// titleWholeTurnPrefixRules is the closed, per-harness table of prefixes that
// mark a whole injected turn. A turn whose trimmed text starts with one of them
// cleans to the empty string, whatever else the turn contains. A harness listed
// here is cleaned even when it recognizes no wrappers at all.
var titleWholeTurnPrefixRules = map[schema.Harness][]string{
	schema.HarnessClaudeCode: {SkillBodyPrefix, AgentMailPrefix, InterruptedRequestPrefix},
}

// titleWrapperNames returns the recognized wrapper names for one harness, in
// cleanup order. The returned slice is a copy, so a caller cannot widen or
// narrow the compiled policy.
func titleWrapperNames(harness schema.Harness) []string {
	rules := titleWrapperRules[harness]
	names := make([]string, 0, len(rules))
	for _, rule := range rules {
		names = append(names, rule.name)
	}
	return names
}

// titleWholeTurnPrefixes returns the whole-turn injection prefixes for one
// harness. The returned slice is a copy.
func titleWholeTurnPrefixes(harness schema.Harness) []string {
	return append([]string(nil), titleWholeTurnPrefixRules[harness]...)
}

// titleTagTail matches the end of an opening or closing wrapper tag. It accepts
// attributes (real data carries them, for example
// <system-context source="bd-prime.md">) but requires whitespace before them, so
// a longer unlisted tag name can never match a listed one.
const titleTagTail = `(?:\s[^>]*)?>`

// titleWrapper is one compiled wrapper: the whole block, plus its opening and
// closing tags for the balance and residue fail-safes.
type titleWrapper struct {
	name   string
	action titleWrapperAction
	block  *regexp.Regexp
	open   *regexp.Regexp
	closes *regexp.Regexp
}

// titleCleanPolicy is the compiled cleanup policy for one harness. The
// structural token pattern is derived from the same names as the wrappers, so
// the table is the single source of truth for what the validator recognizes.
// tokens is nil when the harness recognizes no wrappers; such a policy still
// applies its whole-turn prefixes.
type titleCleanPolicy struct {
	wrappers []titleWrapper
	tokens   *regexp.Regexp
	prefixes []string
}

var titleCleanPolicies = compileTitleCleanPolicies(titleWrapperRules, titleWholeTurnPrefixRules)

// compileTitleCleanPolicies compiles one cleanup policy per harness named by
// EITHER rule table. A harness declared only by whole-turn prefixes still gets a
// policy, so its prefix rule fires; a harness named by neither table gets no
// policy and keeps its first turn verbatim. It takes both tables as arguments so
// a test can compile any table shape without mutating the production policy.
func compileTitleCleanPolicies(wrapperRules map[schema.Harness][]titleWrapperRule, prefixRules map[schema.Harness][]string) map[schema.Harness]titleCleanPolicy {
	policies := make(map[schema.Harness]titleCleanPolicy, len(wrapperRules)+len(prefixRules))
	compile := func(harness schema.Harness) {
		if _, done := policies[harness]; done {
			return
		}
		rules, prefixes := wrapperRules[harness], prefixRules[harness]
		if len(rules) == 0 && len(prefixes) == 0 {
			return
		}
		policy := titleCleanPolicy{
			wrappers: make([]titleWrapper, 0, len(rules)),
			prefixes: append([]string(nil), prefixes...),
		}
		names := make([]string, 0, len(rules))
		for _, rule := range rules {
			quoted := regexp.QuoteMeta(rule.name)
			policy.wrappers = append(policy.wrappers, titleWrapper{
				name:   rule.name,
				action: rule.action,
				block:  regexp.MustCompile(`(?s)<` + quoted + titleTagTail + `(.*?)</` + quoted + titleTagTail),
				open:   regexp.MustCompile(`<` + quoted + titleTagTail),
				closes: regexp.MustCompile(`</` + quoted + titleTagTail),
			})
			names = append(names, quoted)
		}
		if len(names) != 0 {
			policy.tokens = regexp.MustCompile(`</?(?:` + strings.Join(names, "|") + `)` + titleTagTail)
		}
		policies[harness] = policy
	}
	for harness := range wrapperRules {
		compile(harness)
	}
	for harness := range prefixRules {
		compile(harness)
	}
	return policies
}

func cleanHarnessTitle(input string, harness schema.Harness) (string, error) {
	policy, recognized := titleCleanPolicies[harness]
	if !recognized {
		return input, nil
	}
	return policy.clean(input)
}

// clean removes the harness-owned markup this policy recognizes. It reports the
// whole-turn prefix rule first, so an injected turn cleans to the empty string
// even when its later markup is unbalanced.
func (policy titleCleanPolicy) clean(input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	for _, prefix := range policy.prefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return "", nil
		}
	}
	if policy.tokens != nil {
		if err := validateTitleWrapperStructure(input, policy.tokens); err != nil {
			return "", err
		}
	}
	out := input
	for _, wrapper := range policy.wrappers {
		if len(wrapper.open.FindAllStringIndex(out, -1)) != len(wrapper.closes.FindAllStringIndex(out, -1)) {
			return "", &actionableError{what: fmt.Sprintf("recognized transcript wrapper %q is unbalanced", wrapper.name), why: "the indexed first-turn content contains an opening or closing wrapper without its matching pair", where: "redact.(*TitlePipeline).Generate", when: "cleaning harness markup before title redaction", means: "no title was generated because partial wrapper content could contain system-injected text", fix: "supply the complete first user turn or use the caller's safe generic-title fallback"}
		}
		for wrapper.block.MatchString(out) {
			if wrapper.action == titleWrapperDrop {
				out = wrapper.block.ReplaceAllString(out, "")
			} else {
				out = wrapper.block.ReplaceAllString(out, "$1")
			}
		}
		if wrapper.open.MatchString(out) || wrapper.closes.MatchString(out) {
			return "", &actionableError{what: fmt.Sprintf("recognized transcript wrapper %q is malformed", wrapper.name), why: "the wrapper boundaries are crossed or nested in a form that cannot be cleaned deterministically", where: "redact.(*TitlePipeline).Generate", when: "cleaning harness markup before title redaction", means: "no title was generated because unchecked wrapper content could contain system-injected text", fix: "supply a complete non-nested first user turn or use the caller's safe generic-title fallback"}
		}
	}
	return strings.TrimSpace(out), nil
}

func validateTitleWrapperStructure(input string, tokens *regexp.Regexp) error {
	var stack []string
	nested := ""
	for _, location := range tokens.FindAllStringIndex(input, -1) {
		token := input[location[0]:location[1]]
		closing := strings.HasPrefix(token, "</")
		name := titleWrapperTokenName(token)
		if !closing {
			if len(stack) != 0 && nested == "" {
				nested = name
			}
			stack = append(stack, name)
			continue
		}
		if len(stack) == 0 || stack[len(stack)-1] != name {
			return malformedTitleWrapperError(name, "crossed")
		}
		stack = stack[:len(stack)-1]
	}
	if len(stack) != 0 {
		return malformedTitleWrapperError(stack[len(stack)-1], "unbalanced")
	}
	if nested != "" {
		return malformedTitleWrapperError(nested, "nested")
	}
	return nil
}

// titleWrapperTokenName returns the wrapper name inside one opening or closing
// tag, discarding any attributes.
func titleWrapperTokenName(token string) string {
	name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(token, "</"), "<"), ">")
	if cut := strings.IndexFunc(name, unicode.IsSpace); cut >= 0 {
		name = name[:cut]
	}
	return name
}

func malformedTitleWrapperError(name, shape string) error {
	return &actionableError{what: fmt.Sprintf("recognized transcript wrapper %q is %s", name, shape), why: "the wrapper boundaries cannot be cleaned deterministically", where: "redact.(*TitlePipeline).Generate", when: "cleaning harness markup before title redaction", means: "no title was generated because unchecked wrapper content could contain system-injected text", fix: "supply a complete non-nested first user turn or use the caller's safe generic-title fallback"}
}

var (
	unixSpacedTitlePathPattern    = regexp.MustCompile(`/(?:Users|home)/[^/\s]+ [^/\s]+/[^\s]+`)
	windowsSpacedTitlePathPattern = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[^\\\s]+ [^\\\s]+\\[^\s]+`)
	unixTitlePathPattern          = regexp.MustCompile(`/(?:Users|home)/[^/\s]+(?:/[^\s]+)*`)
	windowsTitlePathPattern       = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[^\\\s]+(?:\\[^\s]+)*`)
)

func normalizeTitlePaths(input, projectPath string) (string, bool) {
	changed := false
	if replacement, ok := normalizedProjectRoot(projectPath); ok {
		input = replaceExactProjectPaths(input, projectPath, replacement, &changed)
	}
	normalize := func(candidate string, windows bool) string {
		replacement := normalizeOneTitlePath(candidate, projectPath, windows)
		if replacement != candidate {
			changed = true
		}
		return replacement
	}
	out := unixSpacedTitlePathPattern.ReplaceAllStringFunc(input, func(path string) string { return normalize(path, false) })
	out = windowsSpacedTitlePathPattern.ReplaceAllStringFunc(out, func(path string) string { return normalize(path, true) })
	out = unixTitlePathPattern.ReplaceAllStringFunc(out, func(path string) string { return normalize(path, false) })
	out = windowsTitlePathPattern.ReplaceAllStringFunc(out, func(path string) string { return normalize(path, true) })
	return out, changed
}

func normalizedProjectRoot(projectPath string) (string, bool) {
	if strings.HasPrefix(projectPath, "/Users/") || strings.HasPrefix(projectPath, "/home/") {
		prefix := "/Users/"
		if strings.HasPrefix(projectPath, "/home/") {
			prefix = "/home/"
		}
		rest := strings.TrimPrefix(strings.TrimSuffix(projectPath, "/"), prefix)
		separator := strings.Index(rest, "/")
		if separator < 1 {
			return "", false
		}
		project := filepath.Base(projectPath)
		return "/" + privatePathPlaceholder + "/" + project, true
	}
	slash := strings.ReplaceAll(projectPath, `\`, "/")
	if len(slash) >= 10 && slash[1] == ':' && strings.EqualFold(slash[2:9], "/Users/") {
		rest := strings.TrimSuffix(slash[9:], "/")
		separator := strings.Index(rest, "/")
		if separator < 1 {
			return "", false
		}
		parts := strings.Split(rest, "/")
		return slash[:3] + privatePathPlaceholder + "/" + parts[len(parts)-1], true
	}
	return "", false
}

// legacyTitleRoots are the two-placeholder path roots written by an earlier rule
// set. A stored title that carries one of them converges on the canonical root
// so one collection never mixes two shapes of the same path.
var legacyTitleRoots = [...]string{"home", "Users"}

// convergeLegacyTitlePath rewrites a path that starts with a two-placeholder
// root ({root}home/<USER>/<PATH>) to the canonical single-placeholder root. The
// check is anchored at the start of the path: a plain substring test also
// accepts the legacy form and would leave it unchanged.
func convergeLegacyTitlePath(path, root string) (string, bool) {
	canonical := root + privatePathPlaceholder
	for _, base := range legacyTitleRoots {
		legacy := root + base + "/" + legacyUserPlaceholder + "/" + privatePathPlaceholder
		if len(path) < len(legacy) || !strings.EqualFold(path[:len(legacy)], legacy) {
			continue
		}
		remainder := path[len(legacy):]
		if remainder == "" {
			return canonical, true
		}
		if strings.HasPrefix(remainder, "/") {
			return canonical + remainder, true
		}
	}
	return "", false
}

func replaceExactProjectPaths(input, projectPath, normalizedRoot string, changed *bool) string {
	if projectPath == "" {
		return input
	}
	windows := strings.Contains(projectPath, `\`)
	searchInput, searchProject := input, strings.TrimSuffix(projectPath, `/\`)
	if windows {
		searchInput, searchProject = strings.ToLower(input), strings.ToLower(searchProject)
	}
	var output strings.Builder
	for {
		index := strings.Index(searchInput, searchProject)
		if index < 0 {
			output.WriteString(input)
			break
		}
		end := index + len(searchProject)
		if end < len(input) && input[end] != '/' && input[end] != '\\' && !isTitlePathTerminator(rune(input[end])) {
			output.WriteString(input[:index+1])
			input, searchInput = input[index+1:], searchInput[index+1:]
			continue
		}
		for end < len(input) && !isTitlePathTerminator(rune(input[end])) {
			end++
		}
		suffix := input[index+len(searchProject) : end]
		output.WriteString(input[:index])
		if windows {
			normalizedRoot = strings.ReplaceAll(normalizedRoot, "/", `\`)
			suffix = strings.ReplaceAll(suffix, `\`, "/")
			suffix = strings.ReplaceAll(suffix, "/", `\`)
		}
		output.WriteString(normalizedRoot)
		output.WriteString(suffix)
		*changed = true
		input, searchInput = input[end:], searchInput[end:]
	}
	return output.String()
}

func isTitlePathTerminator(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`"'<>),;]}`, r)
}

func normalizeOneTitlePath(candidate, projectPath string, windows bool) string {
	separator, volume, path, project := "/", "", candidate, projectPath
	root := "/"
	if windows {
		separator, volume = `\`, candidate[:3]
		path, project = strings.ReplaceAll(candidate, `\`, "/"), strings.ReplaceAll(projectPath, `\`, "/")
		root = strings.ReplaceAll(volume, `\`, "/")
	}
	canonical := root + privatePathPlaceholder
	// Anchored, not a substring test: the legacy two-placeholder form also
	// contains the canonical placeholder, and it must still be rewritten.
	if path == canonical || strings.HasPrefix(path, canonical+"/") {
		return candidate
	}
	if converged, ok := convergeLegacyTitlePath(path, root); ok {
		if windows {
			return strings.ReplaceAll(converged, "/", separator)
		}
		return converged
	}
	parts := strings.Split(path, "/")
	if len(parts) < 4 {
		return candidate
	}
	base := canonical
	project = strings.TrimSuffix(filepath.ToSlash(project), "/")
	if project != "" && (path == project || strings.HasPrefix(path, project+"/")) {
		projectParts := strings.Split(project, "/")
		base += "/" + projectParts[len(projectParts)-1]
		if relative := strings.TrimPrefix(path[len(project):], "/"); relative != "" {
			base += "/" + relative
		}
	}
	if windows {
		base = volume + strings.TrimPrefix(base, root)
		return strings.ReplaceAll(base, "/", separator)
	}
	return base
}

func redactTitleRules(input string, rules []Rule, patterns compiledPatterns) (string, map[CategoryString]struct{}) {
	output, categories, err := redactTitleRulesChecked(input, rules, patterns, nil)
	if err != nil {
		return "<REDACTED>", map[CategoryString]struct{}{CategoryStringCredential: {}}
	}
	return output, categories
}

func redactTitleRulesChecked(input string, rules []Rule, patterns compiledPatterns, scans *patternScanner) (string, map[CategoryString]struct{}, error) {
	categories := make(map[CategoryString]struct{})
	matches, err := detectWithRulesChecked(input, rules, len(rules), patterns, scans, nil, nil)
	if err != nil {
		return "", nil, err
	}
	output, applied := redactWithRules(input, matches, rules, patterns)
	for _, match := range applied {
		if category := match.Category.String(); category != "" {
			categories[category] = struct{}{}
		}
	}
	return output, categories, nil
}

func orderedTitleCategories(set map[CategoryString]struct{}) []CategoryString {
	order := [...]CategoryString{CategoryStringCredential, CategoryStringPII, CategoryStringPath, CategoryStringInternal}
	result := make([]CategoryString, 0, len(set))
	for _, category := range order {
		if _, ok := set[category]; ok {
			result = append(result, category)
		}
	}
	return result
}

func capTitle(input string) string {
	runes := []rune(input)
	if len(runes) <= titleCodePointLimit {
		return strings.TrimRightFunc(input, unicode.IsSpace)
	}
	cut := titleCodePointLimit
	for i := titleCodePointLimit - 1; i >= 0; i-- {
		if unicode.IsSpace(runes[i]) {
			cut = i
			break
		}
	}
	return strings.TrimRightFunc(string(runes[:cut]), unicode.IsSpace)
}
