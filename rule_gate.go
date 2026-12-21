package redact

import (
	"fmt"
	"math/bits"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ruleGate stores cheap prefilter bounds for a built-in rule pattern without
// extending the exported Rule struct layout (matching valueRules in detect.go).
// RequiredLiterals is a disjunction: any one literal admits the value.
// RequiredClasses is a conjunction: every class needs at least one member byte.
// foldCase folds required literals only; a class stays byte-exact.
type ruleGate struct {
	id               string
	requiredLiterals []string
	// requiredClasses is a conjunction of byte classes. Every class needs at
	// least one member byte in the value. Each member byte must necessarily
	// appear in every string the pattern matches, in every case and encoding the
	// pattern accepts. A class is byte-exact, so foldCase does not apply to it,
	// and a class cannot express "or": a one- or two-byte requirement belongs in
	// requiredLiterals, which uses a vectorized search.
	requiredClasses []byteSet
	minMatchBytes   int
	foldCase        bool
}

// byteSet is a set of byte values, so a class is a union of member bytes. The
// zero value is empty and contains no byte, including NUL, so an empty set
// never admits a byte on its own.
type byteSet [4]uint64

// newByteSet builds a set from its member bytes.
func newByteSet(members ...byte) byteSet {
	var set byteSet
	for _, member := range members {
		set[member>>6] |= uint64(1) << (member & 63)
	}
	return set
}

// newByteRange builds a set from the inclusive byte range first..last. Bounds
// and members are byte values, not runes: a member above 0x7F therefore matches
// UTF-8 continuation bytes, not a whole rune. The reversed range first > last
// is empty.
func newByteRange(first, last byte) byteSet {
	var set byteSet
	if first > last {
		return set
	}
	for member := int(first); member <= int(last); member++ {
		set[member>>6] |= uint64(1) << uint(member&63)
	}
	return set
}

// union returns the set of bytes in either b or other.
func (b byteSet) union(other byteSet) byteSet {
	for i := range b {
		b[i] |= other[i]
	}
	return b
}

// singleton returns the only member byte when the set holds exactly one.
func (b byteSet) singleton() (byte, bool) {
	if bits.OnesCount64(b[0])+bits.OnesCount64(b[1])+bits.OnesCount64(b[2])+bits.OnesCount64(b[3]) != 1 {
		return 0, false
	}
	for word, members := range b {
		if members == 0 {
			continue
		}
		return byte(word*64 + bits.TrailingZeros64(members)), true
	}
	return 0, false
}

// contains reports whether c is a member of the set.
func (b byteSet) contains(c byte) bool {
	return b[c>>6]&(uint64(1)<<(c&63)) != 0
}

// empty reports whether the set has no members.
func (b byteSet) empty() bool {
	return b == byteSet{}
}

// intersects reports whether b and other share a member byte. It answers a
// required class from a set of bytes a value holds, so the batched prefilter
// and containsClassByte read the same membership model: the batched answer
// cannot admit a class that containsClassByte would reject.
func (b byteSet) intersects(other byteSet) bool {
	return b[0]&other[0]|b[1]&other[1]|b[2]&other[2]|b[3]&other[3] != 0
}

// ruleGates maps built-in rule patterns to prefilter bounds verified against
// rule_gate_test.go. Every case-insensitive rule must set foldCase explicitly
// rather than inferring flags from regex syntax.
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
	emailPattern: {
		id:               "email",
		requiredLiterals: []string{"@"},
		minMatchBytes:    6,
	},
	phoneUSPattern: {
		id:              "phone_us",
		requiredClasses: []byteSet{newByteRange('0', '9')},
		minMatchBytes:   12,
	},
	ssnPattern: {
		id:               "ssn",
		requiredLiterals: []string{"-"},
		requiredClasses:  []byteSet{newByteRange('0', '9')},
		minMatchBytes:    11,
	},
	creditCardPattern: {
		id:              "credit_card",
		requiredClasses: []byteSet{newByteRange('0', '9')},
		minMatchBytes:   16,
	},
	ipAddressPattern: {
		id:               "ip_address",
		requiredLiterals: []string{"."},
		requiredClasses:  []byteSet{newByteRange('0', '9')},
		minMatchBytes:    7,
	},
}

// validateRuleGates ensures every rule referenced by ruleGates still carries
// its registered Pattern pointer and valid prefilter metadata.
func validateRuleGates(rules []Rule) error {
	for _, gate := range ruleGates {
		if len(gate.requiredLiterals) == 0 && len(gate.requiredClasses) == 0 && gate.minMatchBytes <= 0 {
			return &actionableError{
				what:  fmt.Sprintf("rule gate for %q has no required literals, minimum length, or byte classes", gate.id),
				why:   "an empty gate serves no prefilter purpose",
				where: "redact.validateRuleGates",
				when:  "NewRedactor validated built-in prefilter metadata before scanning content",
				means: "the invalid gate was rejected before scanning content",
				fix:   "declare required literals, a positive minimum match length, or a byte class",
			}
		}
		for _, class := range gate.requiredClasses {
			if class.empty() {
				return &actionableError{
					what:  fmt.Sprintf("rule gate for %q declares a byte class with no member", gate.id),
					why:   "an empty class has no member byte, including when a reversed range leaves it empty, and can never admit a value",
					where: "redact.validateRuleGates",
					when:  "NewRedactor validated built-in prefilter metadata before scanning content",
					means: "the invalid gate was rejected before scanning content",
					fix:   "declare at least one member byte or remove the class from ruleGates",
				}
			}
			if letter, equivalent, uncovered := uncoveredFoldEquivalent(class); gate.foldCase && uncovered {
				return &actionableError{
					what:  fmt.Sprintf("rule gate for %q declares a byte class holding %q without its case-fold equivalent %U", gate.id, letter, equivalent),
					why:   "a case-insensitive pattern matches every simple case-fold equivalent of a letter in its place, including U+212A KELVIN SIGN for k and U+017F LATIN SMALL LETTER LONG S for s",
					where: "redact.validateRuleGates",
					when:  "NewRedactor validated built-in prefilter metadata before scanning content",
					means: "the class could reject a match the pattern accepts, so the invalid gate was rejected before scanning content",
					fix:   "add a byte of every case-fold equivalent of each ASCII letter in the class: the other ASCII case, and the UTF-8 encoding of U+212A for k and of U+017F for s",
				}
			}
		}
		if len(gate.requiredClasses) > 0 && len(gate.requiredLiterals) == 0 && gate.minMatchBytes <= 0 {
			return &actionableError{
				what:  fmt.Sprintf("rule gate for %q declares byte classes without required literals or a minimum length", gate.id),
				why:   "a class-only gate needs a positive minimum length so construction validation and the reviewed boundary test agree on the shortest match",
				where: "redact.validateRuleGates",
				when:  "NewRedactor validated built-in prefilter metadata before scanning content",
				means: "the invalid gate was rejected before scanning content",
				fix:   "declare a positive minimum match length alongside the byte classes",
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
		gate, gated := ruleGates[rule.Pattern]
		if !gated {
			for _, candidate := range ruleGates {
				if candidate.id == rule.ID {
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
			continue
		}
		if gate.id != rule.ID {
			return &actionableError{
				what:  fmt.Sprintf("rule gate for %q is registered on the pattern of rule %q", gate.id, rule.ID),
				why:   "a gate id must name the rule that owns its compiled pattern pointer",
				where: "redact.validateRuleGates",
				when:  "NewRedactor validated built-in prefilter metadata before scanning content",
				means: "the mismatched gate would prefilter another rule's input, so no redactor was created",
				fix:   "keep the gate id and the rule id identical, or register the gate on the rule's package-level pattern",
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
//
// Checks run in this order: the O(1) length bound, then every byte class, then
// the literal disjunction. The class loop runs before the literals because it
// exits at the first rejecting value; it is a scalar byte scan and is not
// cheaper per byte than a vectorized literal search. A one- or two-byte
// requirement therefore belongs in requiredLiterals, not in a class.
func admits(gate ruleGate, value string) bool {
	if gate.minMatchBytes > 0 && len(value) < gate.minMatchBytes {
		return false
	}
	for _, class := range gate.requiredClasses {
		if !containsClassByte(value, class) {
			return false
		}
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

// containsClassByte reports whether value holds at least one member byte of
// class. An empty class holds no member byte, so it rejects every value. The
// scan is scalar; a singleton class uses strings.IndexByte so it cannot be far
// slower than the same requirement expressed as a one-byte literal.
func containsClassByte(value string, class byteSet) bool {
	if member, single := class.singleton(); single {
		return strings.IndexByte(value, member) >= 0
	}
	for i := 0; i < len(value); i++ {
		if class.contains(value[i]) {
			return true
		}
	}
	return false
}

// uncoveredFoldEquivalent reports the first ASCII letter in class that has a
// simple case-fold equivalent with no byte in class. RE2 and stdlib (?i) match
// every rune of a letter's fold orbit in its place: the other ASCII case, and
// also U+212A KELVIN SIGN for k and U+017F LATIN SMALL LETTER LONG S for s (see
// containsFoldRE2). A match holds every byte of the rune it carries, so a class
// is safe under foldCase when it holds at least one byte of every equivalent.
// Widening a class to cover an equivalent cannot reject a real match.
func uncoveredFoldEquivalent(class byteSet) (letter byte, equivalent rune, uncovered bool) {
	for c := byte(0); c < utf8.RuneSelf; c++ {
		if !class.contains(c) {
			continue
		}
		for r := unicode.SimpleFold(rune(c)); r != rune(c); r = unicode.SimpleFold(r) {
			if !holdsRuneByte(class, r) {
				return c, r, true
			}
		}
	}
	return 0, 0, false
}

// holdsRuneByte reports whether class holds any byte of the UTF-8 encoding of r.
func holdsRuneByte(class byteSet, r rune) bool {
	var encoded [utf8.UTFMax]byte
	for _, b := range encoded[:utf8.EncodeRune(encoded[:], r)] {
		if class.contains(b) {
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
