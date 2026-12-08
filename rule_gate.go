package redact

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ruleGate stores cheap prefilter bounds for a built-in rule pattern without
// extending the exported Rule struct layout (matching valueRules in detect.go).
type ruleGate struct {
	id               string
	requiredLiterals []string
	minMatchBytes    int
	foldCase         bool
}

// ruleGates maps built-in vendor-token and private-key patterns to prefilter
// bounds verified against rule_gate_test.go. Every case-insensitive rule must
// set foldCase explicitly rather than inferring flags from regex syntax.
var ruleGates = map[*regexp.Regexp]ruleGate{
	privateKeyBlockPattern: {
		id:               "private_key_block",
		requiredLiterals: []string{"PRIVATE KEY", "PuTTY-User-Key-File-2"},
		minMatchBytes:    21,
	},
	slackWebhookURLPattern: {
		id:               "slack_webhook_url",
		requiredLiterals: []string{"hooks.slack.com/services/"},
		minMatchBytes:    40,
		foldCase:         true,
	},
	slackTokenPattern: {
		id:               "slack_token",
		requiredLiterals: []string{"xox"},
		minMatchBytes:    8,
		foldCase:         true,
	},
	stripeKeyPattern: {
		id:               "stripe_key",
		requiredLiterals: []string{"_live_", "_test_"},
		minMatchBytes:    32,
	},
	githubPATPattern: {
		id:               "github_pat",
		requiredLiterals: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		minMatchBytes:    40,
	},
	awsAccessKeyPattern: {
		id: "aws_access_key",
		requiredLiterals: []string{
			"A3T", "ABIA", "ACCA", "AKIA", "AGPA", "AIDA",
			"AROA", "AIPA", "ANPA", "ANVA", "ASIA",
		},
		minMatchBytes: 20,
	},
	gitlabPATPattern: {
		id:               "gitlab_pat",
		requiredLiterals: []string{"glpat-", "gldt-", "glft-", "glsoat-", "glrt-"},
		minMatchBytes:    25,
	},
	artifactoryAPITokenPattern: {
		id:               "artifactory_api_token",
		requiredLiterals: []string{"AKC"},
		minMatchBytes:    13,
	},
	artifactoryPasswordPattern: {
		id:               "artifactory_password",
		requiredLiterals: []string{"AP"},
		minMatchBytes:    11,
	},
}

// validateRuleGates ensures every rule referenced by ruleGates still carries
// its registered Pattern pointer and valid prefilter metadata.
func validateRuleGates(rules []Rule) error {
	for _, gate := range ruleGates {
		if len(gate.requiredLiterals) == 0 && gate.minMatchBytes <= 0 {
			return &actionableError{
				what:  fmt.Sprintf("rule gate for %q has neither literals nor a minimum length", gate.id),
				why:   "an empty gate serves no prefilter purpose",
				where: "redact.validateRuleGates",
				when:  "NewRedactor validated built-in prefilter metadata before scanning content",
				means: "the invalid gate was rejected before scanning content",
				fix:   "declare non-empty required literals or a positive minimum match length",
			}
		}
		for _, literal := range gate.requiredLiterals {
			if literal == "" {
				return &actionableError{
					what:  fmt.Sprintf("rule gate for %q declares an empty required literal", gate.id),
					why:   "an empty literal trivially matches every byte offset",
					where: "redact.validateRuleGates",
					when:  "NewRedactor validated built-in prefilter metadata before scanning content",
					means: "the invalid gate was rejected before scanning content",
					fix:   "remove the empty literal from ruleGates",
				}
			}
		}
	}
	for _, rule := range rules {
		for _, gate := range ruleGates {
			if gate.id != rule.ID || ruleGates[rule.Pattern].id == rule.ID {
				continue
			}
			return &actionableError{
				what:  fmt.Sprintf("built-in redaction rule %q has a pattern missing from ruleGates", rule.ID),
				why:   "prefilter gates key on the compiled pattern pointer to avoid modifying exported Rule fields",
				where: "redact.validateRuleGates",
				when:  "NewRedactor validated built-in prefilter metadata before scanning content",
				means: "the rule would bypass its verified prefilter gate, so no redactor was created",
				fix:   "keep the rule's package-level compiled pattern or update ruleGates alongside it",
			}
		}
	}
	return nil
}

// admits reports whether value can possibly match gate.
//
// The contract is one-directional: a false return guarantees value cannot match
// the rule's pattern, so the detector skips invoking the regex engine; a true
// return admits value to regex evaluation. admits must never reject an input
// that the rule's pattern would match.
func admits(gate ruleGate, value string) bool {
	if gate.minMatchBytes > 0 && len(value) < gate.minMatchBytes {
		return false
	}
	if len(gate.requiredLiterals) == 0 {
		return true
	}
	for _, literal := range gate.requiredLiterals {
		if containsLiteral(value, literal, gate.foldCase) {
			return true
		}
	}
	return false
}

// containsLiteral reports whether value holds literal, folding case under
// RE2/stdlib (?i) semantics when fold is set.
func containsLiteral(value, literal string, fold bool) bool {
	if !fold {
		return strings.Contains(value, literal)
	}
	return containsFoldRE2(value, literal)
}

// containsFoldRE2 checks whether ASCII literal appears in value using RE2 / Go
// stdlib (?i) simple case folding without allocating a lowercased copy.
// In Unicode simple case folding, the only non-ASCII runes that fold with ASCII
// letters are U+212A (Kelvin sign -> 'k') and U+017F (long s -> 's').
func containsFoldRE2(value, literal string) bool {
	if literal == "" {
		return true
	}
	if len(literal) > len(value) {
		return false
	}
	firstByte := lowerASCII(literal[0])
	for start := 0; start < len(value); {
		r, firstWidth := decodeByteOrRune(value, start)
		if matchesFoldByte(r, firstByte) {
			pos := start + firstWidth
			matched := true
			for offset := 1; offset < len(literal); offset++ {
				if pos >= len(value) {
					matched = false
					break
				}
				nextRune, width := decodeByteOrRune(value, pos)
				if !matchesFoldByte(nextRune, lowerASCII(literal[offset])) {
					matched = false
					break
				}
				pos += width
			}
			if matched {
				return true
			}
		}
		start += firstWidth
	}
	return false
}

func decodeByteOrRune(value string, pos int) (rune, int) {
	b := value[pos]
	if b < utf8.RuneSelf {
		return rune(b), 1
	}
	return utf8.DecodeRuneInString(value[pos:])
}

func matchesFoldByte(r rune, targetLowerASCII byte) bool {
	if r < utf8.RuneSelf {
		return lowerASCII(byte(r)) == targetLowerASCII
	}
	switch r {
	case '\u212A':
		return targetLowerASCII == 'k'
	case '\u017F':
		return targetLowerASCII == 's'
	default:
		return false
	}
}

// lowerASCII lowercases an ASCII letter and leaves every other byte alone.
func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
