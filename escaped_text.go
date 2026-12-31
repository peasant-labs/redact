package redact

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Values inside JSON text. A tool input or output often holds JSON as text, and
// there "dana@example.com" can be written dana\u0040example.com, "/" as "\/"
// and "\" as "\\". The patterns match the plain form, so the detector also
// scans the decoded text and maps what it finds back to the input.
//
// The text is split at its quotes. Every part that holds an escape is decoded
// and scanned as a text of its own, so a match cannot leave its string. JSON
// inside a JSON string is escaped once more, so a decoded text is treated the
// same way again, up to maxEscapeDepth times. A text that still holds escapes
// after that is refused.
//
// A match always covers whole escapes, so replacing it leaves valid JSON.

// maxEscapeDepth is how many times a text is decoded. Each time halves a run of
// backslashes, so only an escape that spells another backslash, over and over,
// can need as many.
const maxEscapeDepth = 32

// textPart is the text between two quotes: input[start:end].
type textPart struct {
	start, end int
	// jsonString: the part has a quote on both sides on its line and holds no
	// escape that JSON does not have, so an escape in it means what it says. In
	// other text a backslash can be a backslash: DOMAIN\nadia.
	jsonString bool
}

// escapedParts returns the parts of input that hold a backslash.
func escapedParts(input string) []textPart {
	var parts []textPart
	part := textPart{}
	quoted, escaped, valid := false, false, true
	finish := func(end int, atQuote bool) {
		if escaped {
			part.end = end
			part.jsonString = quoted && atQuote && valid
			parts = append(parts, part)
		}
		part = textPart{start: end + 1}
		quoted, escaped, valid = atQuote, false, true
	}
	for i := 0; i < len(input); {
		switch input[i] {
		case '"':
			finish(i, true)
		case '\n':
			finish(i, false)
		case '\\':
			escaped = true
			_, width, ok := jsonEscape(input[i:])
			valid = valid && ok
			i += width
			continue
		}
		i++
	}
	finish(len(input), false)
	return parts
}

// jsonEscape decodes the escape that input starts with. When it is none that
// JSON has, ok is false and width is that of the backslash.
func jsonEscape(input string) (r rune, width int, ok bool) {
	if len(input) < 2 {
		return '\\', 1, false
	}
	switch input[1] {
	case '"', '\\', '/':
		return rune(input[1]), 2, true
	case 'b':
		return '\b', 2, true
	case 'f':
		return '\f', 2, true
	case 'n':
		return '\n', 2, true
	case 'r':
		return '\r', 2, true
	case 't':
		return '\t', 2, true
	case 'u':
		const size = len(`\u0040`)
		if len(input) < size {
			break
		}
		r, ok := hexRune(input[2:size])
		if !ok {
			break
		}
		if !utf16.IsSurrogate(r) {
			return r, size, true
		}
		if len(input) >= 2*size && input[size] == '\\' && input[size+1] == 'u' {
			if low, ok := hexRune(input[size+2 : 2*size]); ok {
				if pair := utf16.DecodeRune(r, low); pair != utf8.RuneError {
					return pair, 2 * size, true
				}
			}
		}
	}
	return '\\', 1, false
}

// decodedRun maps a piece of decoded text to the input. An escape is a run of
// its own, any other run is a copy.
type decodedRun struct {
	at     int // offset in the decoded text
	source int // offset in the input
	width  int // of the escape in the input, or zero for a copy
	part   int // index of the part
}

// decodedText is the parts of an input, decoded, with a line end after each.
type decodedText struct {
	text  string
	runs  []decodedRun
	parts []textPart
}

// decodeParts decodes the parts of input. letters says whether "\n" and the
// other escapes of one letter are decoded in a part that is no JSON string. A
// part in which that leaves nothing to decode is left out: it was scanned.
func decodeParts(input string, parts []textPart, letters bool) decodedText {
	decoded := decodedText{parts: parts}
	text := make([]byte, 0, len(input))
	for index, part := range parts {
		copied, textStart, runStart := part.start, len(text), len(decoded.runs)
		copyTo := func(end int) {
			if end > copied {
				decoded.runs = append(decoded.runs, decodedRun{at: len(text), source: copied, part: index})
				text = append(text, input[copied:end]...)
			}
		}
		for i := part.start; i < part.end; {
			if input[i] != '\\' {
				i++
				continue
			}
			r, width, ok := jsonEscape(input[i:part.end])
			if ok && (letters || part.jsonString || strings.IndexByte("bfnrt", input[i+1]) < 0) {
				copyTo(i)
				decoded.runs = append(decoded.runs, decodedRun{at: len(text), source: i, width: width, part: index})
				text = utf8.AppendRune(text, r)
				copied = i + width
			}
			i += width
		}
		if copied == part.start {
			text, decoded.runs = text[:textStart], decoded.runs[:runStart]
			continue
		}
		copyTo(part.end)
		// The line end between two parts belongs to the part before it.
		decoded.runs = append(decoded.runs, decodedRun{at: len(text), source: part.end, part: index})
		text = append(text, '\n')
	}
	decoded.text = string(text)
	return decoded
}

// run returns the run that holds the byte at offset.
func (d *decodedText) run(offset int) decodedRun {
	return d.runs[sort.Search(len(d.runs), func(i int) bool { return d.runs[i].at > offset })-1]
}

// source returns the part of the input that text[start:end] was decoded from,
// and the index of the part. It is not ok when the text is from two parts.
func (d *decodedText) source(start, end int) (from, to, part int, ok bool) {
	first, last := d.run(start), d.run(end-1)
	from, to = first.source, last.source+last.width
	if first.width == 0 {
		from += start - first.at
	}
	if last.width == 0 {
		to += end - last.at
	}
	to = min(to, d.parts[last.part].end)
	return from, to, first.part, first.part == last.part && from < to
}

// decodedScanner returns the scanner for the decoded form of a text that s
// scans, or nil when that text was decoded often enough.
func (s *patternScanner) decodedScanner() *patternScanner {
	decoded := patternScanner{policy: DefaultMaxInputBytesPolicy, engine: goRegexpEngine{}}
	if s != nil {
		decoded = *s
	}
	if decoded.depth++; decoded.depth > maxEscapeDepth {
		return nil
	}
	return &decoded
}

// addEscaped adds what the rules find in the decoded form of input. The matches
// of d are those of the input itself, settled and in order.
func (d *detectedMatches) addEscaped(input string, rules []Rule, builtins int, patterns compiledPatterns, scans *patternScanner) error {
	d.releaseQuotes(input, rules)
	if scans != nil && scans.asIs {
		return nil
	}
	if strings.IndexByte(input, '\\') < 0 {
		return nil
	}
	parts := escapedParts(input)
	if scans != nil && scans.depth > 0 {
		d.dropReadAsBreak(input, rules, parts)
	}
	// In a text that was decoded, what looks like "\n" outside a string is a
	// backslash and an "n": the path in {"path": "C:\\new"}. The input itself
	// can be cut out of JSON text, so there it is read as an escape.
	decoded := decodeParts(input, parts, scans == nil || scans.depth == 0)
	if decoded.text == "" {
		return nil
	}
	next := scans.decodedScanner()
	if next == nil {
		return ErrInputEscapedTooOften
	}
	if err := d.addNamed(input, parts, rules, builtins, patterns, next); err != nil {
		return err
	}
	var ruleOf []int
	matches, err := detectWithRulesChecked(decoded.text, rules, builtins, patterns, next, func(rule int) { ruleOf = append(ruleOf, rule) })
	if err != nil {
		return err
	}
	var added detectedMatches
	for i, match := range matches {
		rule := rules[ruleOf[i]]
		start, end := match.Offset, match.Offset+match.Length
		if !keepsSurroundings(rule) {
			start, end = trimLineEnds(decoded.text, start, end)
		}
		if start >= end {
			continue
		}
		from, to, part, ok := decoded.source(start, end)
		if !ok {
			continue
		}
		match.Offset, match.Length, match.MatchedText = from, to-from, input[from:to]
		added.add(match, matchSource{rule: ruleOf[i], builtin: ruleOf[i] < builtins, part: part + 1})
	}
	d.mergeEscaped(input, added, parts)
	return nil
}

// addNamed adds the values that a rule finds by the name of their member, when
// that name is written with an escape: {"pass\u0077ord": "..."}. The parts are
// decoded one by one, and a name and its value are two parts. So the rules also
// read the input with only its names decoded.
func (d *detectedMatches) addNamed(input string, parts []textPart, rules []Rule, builtins int, patterns compiledPatterns, scans *patternScanner) error {
	decoded := decodeNames(input, parts)
	if decoded.text == "" {
		return nil
	}
	once := *scans
	once.asIs = true
	var ruleOf []int
	matches, err := detectWithRulesChecked(decoded.text, rules, builtins, patterns, &once, func(rule int) { ruleOf = append(ruleOf, rule) })
	if err != nil {
		return err
	}
	known := make(map[[2]int]bool, len(d.matches))
	for i, match := range d.matches {
		known[[2]int{d.sources[i].rule, match.Offset}] = true
	}
	added := false
	for i, match := range matches {
		from, to, _, ok := decoded.source(match.Offset, match.Offset+match.Length)
		if !ok || known[[2]int{ruleOf[i], from}] {
			continue // found without the name
		}
		match.Offset, match.Length, match.MatchedText = from, to-from, input[from:to]
		d.add(match, matchSource{rule: ruleOf[i], builtin: ruleOf[i] < builtins, construct: from})
		added = true
	}
	if added {
		sortMatches(d)
	}
	return nil
}

// decodeNames decodes the parts that are the name of a member, and copies
// everything else. The text is empty when no name holds an escape.
func decodeNames(input string, parts []textPart) decodedText {
	decoded := decodedText{parts: []textPart{{end: len(input)}}}
	var text []byte
	copied := 0
	copyTo := func(end int) {
		if end > copied {
			decoded.runs = append(decoded.runs, decodedRun{at: len(text), source: copied})
			text = append(text, input[copied:end]...)
		}
	}
	for _, part := range parts {
		if !part.jsonString || !strings.HasPrefix(strings.TrimLeft(input[part.end+1:], " \t\r\n"), ":") {
			continue
		}
		for i := part.start; i < part.end; {
			if input[i] != '\\' {
				i++
				continue
			}
			r, width, _ := jsonEscape(input[i:part.end])
			copyTo(i)
			decoded.runs = append(decoded.runs, decodedRun{at: len(text), source: i, width: width})
			text = utf8.AppendRune(text, r)
			i += width
			copied = i
		}
	}
	if copied == 0 {
		return decodedText{}
	}
	copyTo(len(input))
	decoded.text = string(text)
	return decoded
}

// dropReadAsBreak drops the matches in a decoded text that depend on an escape
// which is none. Three kinds of rules need the start of a word and take "\n" for
// a line end (see encodedBreakLetters). In a decoded text it is one only inside
// a string: in {"path": "C:\\nhf_..."} no token starts after the "n".
func (d *detectedMatches) dropReadAsBreak(input string, rules []Rule, parts []textPart) {
	kept := 0
	for i, match := range d.matches {
		source := d.sources[i]
		rule := rules[source.rule]
		letter := -1
		switch value := valueRules[rule.Pattern]; {
		case !source.builtin:
		case rule.ID == jwkPrivateMemberRuleID:
			letter = match.Offset + 1
		case rule.ID == cookieHeaderRuleID:
			letter = source.construct
		case value.knowsFormat && rule.ID != privateKeyRuleID:
			letter = match.Offset - 1
		}
		if letter >= 0 && endsEncodedBreak(input, letter+1) {
			at := sort.Search(len(parts), func(p int) bool { return parts[p].end > letter })
			if at < len(parts) && !parts[at].jsonString {
				continue
			}
		}
		d.matches[kept], d.sources[kept] = match, source
		kept++
	}
	d.matches, d.sources = d.matches[:kept], d.sources[:kept]
}

// mergeEscaped joins the matches of the input itself and those of its decoded
// form.
//
// Where both hold a match of one rule over the same text, one is kept. Inside a
// JSON string that is the decoded one, because there an escape is not text: the
// address in "\ndana@example.com" starts after the "n". Elsewhere it is the one
// that covers more.
//
// In a JSON string a match that reads over a backslash also gives way to a
// decoded match of any rule that covers its start. The decoded text shows where
// the value ends, and read directly it can run on over a line end or into the
// backslashes of the next quote.
func (d *detectedMatches) mergeEscaped(input string, added detectedMatches, parts []textPart) {
	end := func(m Match) int { return m.Offset + m.Length }
	dropped := make([]bool, len(added.matches))
	var applied []valueSpan
	for _, match := range added.matches {
		if len(applied) == 0 || match.Offset >= applied[len(applied)-1].end {
			applied = append(applied, valueSpan{start: match.Offset, end: end(match)})
		}
	}
	// The matches of one rule do not overlap each other, so each list is read
	// once from start to end.
	byRule := map[int][]int{}
	for j, source := range added.sources {
		byRule[source.rule] = append(byRule[source.rule], j)
	}
	next := 0
	coveredAtStart := func(match Match) bool {
		// Both lists are in order, so each is read once.
		for next < len(applied) && applied[next].end <= match.Offset {
			next++
		}
		return next < len(applied) && applied[next].start <= match.Offset
	}
	joined := detectedMatches{}
	for i, match := range d.matches {
		source := d.sources[i]
		others := byRule[source.rule]
		for len(others) > 0 && end(added.matches[others[0]]) <= match.Offset {
			others = others[1:]
		}
		byRule[source.rule] = others
		inString := false
		if at := sort.Search(len(parts), func(p int) bool { return parts[p].end >= end(match) }); at < len(parts) {
			inString = parts[at].jsonString && parts[at].start <= match.Offset
		}
		if inString && match.Rule != privateKeyRuleID && strings.IndexByte(match.MatchedText, '\\') >= 0 && coveredAtStart(match) {
			continue
		}
		keep := true
		for _, j := range others {
			other := added.matches[j]
			if other.Offset >= end(match) {
				break
			}
			if dropped[j] {
				continue
			}
			covers := match.Offset <= other.Offset && end(match) >= end(other)
			covered := other.Offset <= match.Offset && end(other) >= end(match)
			switch {
			case covers && (!inString || covered || match.Rule == privateKeyRuleID):
				dropped[j] = true
				if covered { // the same text
					source.part = added.sources[j].part
				}
			case covered || inString:
				keep = false
			}
		}
		if !keep {
			continue
		}
		if inString {
			match = coverEscapes(input, match, parts)
		}
		source.direct = true
		joined.add(match, source)
	}
	for j, match := range added.matches {
		if !dropped[j] {
			joined.add(match, added.sources[j])
		}
	}
	sortMatches(&joined)
	// Redact skips a match that starts inside one it applied. What such a match
	// covers after that one must still go when the two are not from one text. In
	// one text they were settled, and get what the plain text would. But a secret
	// that the input itself shows stays covered when the match in front of it is
	// only in the decoded text.
	stopped, stoppedPart, stoppedDirect, moved := 0, 0, false, false
	for i := range joined.matches {
		match, source := &joined.matches[i], &joined.sources[i]
		stop := end(*match)
		if match.Offset < stopped && stop > stopped && (source.part != stoppedPart || source.direct && !stoppedDirect && match.Category == CategorySecrets) {
			match.Offset, match.Length, match.MatchedText = stopped, stop-stopped, input[stopped:stop]
			moved = true
		}
		if match.Offset >= stopped {
			stopped, stoppedPart, stoppedDirect = stop, source.part, source.direct
		}
	}
	if moved {
		sortMatches(&joined)
	}
	*d = joined
}

// coverEscapes makes a match in a JSON string begin and end between two
// characters of the string, and not inside an escape.
func coverEscapes(input string, match Match, parts []textPart) Match {
	start, stop := match.Offset, match.Offset+match.Length
	part := parts[sort.Search(len(parts), func(p int) bool { return parts[p].end >= stop })]
	// An escape is at most two \uXXXX long, and a run of backslashes says where
	// the escapes in it begin only when read from its first one.
	at := max(part.start, start-2*len(`\u0040`))
	for at > part.start && input[at-1] == '\\' {
		at--
	}
	from, to := start, stop
	for at < stop {
		width := 1
		if input[at] == '\\' {
			_, width, _ = jsonEscape(input[at:part.end])
		}
		if at < start && at+width > start {
			from = at
		}
		if at < stop && at+width > stop {
			to = at + width
		}
		at += width
	}
	match.Offset, match.Length, match.MatchedText = from, to-from, input[from:to]
	return match
}

// releaseQuotes gives back the quotes at the ends of a match that holds no
// other quote. Some patterns read the character next to a token to know that
// the token ends there. Without its quote the text is no longer JSON.
func (d *detectedMatches) releaseQuotes(input string, rules []Rule) {
	moved := false
	for i := range d.matches {
		match := &d.matches[i]
		start, end := match.Offset, match.Offset+match.Length
		if !d.sources[i].builtin || end-start < 3 || input[start] != '"' && input[end-1] != '"' || keepsSurroundings(rules[d.sources[i].rule]) {
			continue
		}
		if strings.IndexByte(input[start+1:end-1], '"') >= 0 {
			continue
		}
		if input[start] == '"' {
			start++
		}
		if input[end-1] == '"' {
			end--
		}
		moved = moved || start != match.Offset
		match.Offset, match.Length, match.MatchedText = start, end-start, input[start:end]
	}
	if moved {
		sortMatches(d)
	}
}

// keepsSurroundings reports whether the replacement of a rule puts back what
// its match takes around the value, or the match is the value alone.
func keepsSurroundings(rule Rule) bool {
	_, isValue := valueRules[rule.Pattern]
	return isValue || needsExpansion(rule.Replacement)
}

// needsExpansion reports whether a replacement depends on the text it stands
// in: it refers to a group, or holds a character that JSON text escapes.
func needsExpansion(replacement string) bool {
	return containsBackref(replacement) || strings.ContainsAny(replacement, `"\`)
}

func trimLineEnds(text string, start, end int) (int, int) {
	for start < end && strings.IndexByte(" \t\r\n", text[start]) >= 0 {
		start++
	}
	for start < end && strings.IndexByte(" \t\r\n", text[end-1]) >= 0 {
		end--
	}
	return start, end
}

// expandEscaped returns the replacement for a match whose text holds escapes,
// for a rule whose replacement needsExpansion. It decodes the text until the
// pattern matches all of it, copies the groups as they stand in the input, and
// escapes the rest of the replacement as often. When the pattern matches at no
// depth, because the match was shortened, the replacement loses its groups.
func expandEscaped(rule Rule, matched string) string {
	var levels []decodedText
	text, template := matched, rule.Replacement
	for {
		if groups := rule.Pattern.FindStringSubmatchIndex(text); groups != nil && groups[0] == 0 && groups[1] == len(text) {
			groups = slices.Clone(groups)
			for i := 0; i < len(groups); i += 2 {
				if groups[i] < 0 {
					continue
				}
				empty := groups[i] == groups[i+1]
				for level := len(levels) - 1; level >= 0 && !empty; level-- {
					groups[i], groups[i+1], _, _ = levels[level].source(groups[i], groups[i+1])
				}
				if empty {
					groups[i], groups[i+1] = 0, 0
				}
			}
			return string(rule.Pattern.ExpandString(nil, template, matched, groups))
		}
		if len(levels) == maxEscapeDepth || strings.IndexByte(text, '\\') < 0 {
			return groupReference.ReplaceAllLiteralString(template, "")
		}
		decoded := decodeParts(text, []textPart{{end: len(text)}}, true)
		levels = append(levels, decoded)
		text = strings.TrimSuffix(decoded.text, "\n")
		template = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(template)
	}
}

var groupReference = regexp.MustCompile(`\$(?:\{\w*\}|\w+)`)
