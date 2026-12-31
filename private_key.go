package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The rule for private keys. Its pattern finds only the lines that mark one: a
// PEM, PGP or SSH2 BEGIN or END line, and three lines of a PuTTY file. The
// scan in this file then reads the text around the marker and takes the whole
// key, because no pattern can do that and still stop where a cut-off key ends.
//
// The scan reads a key the way people and tools print it: with either line end,
// indented, quoted, commented out, in a diff, with line numbers or a log prefix
// in front, on one line, inside a string literal, and with its line ends
// escaped once or more. It stops at the first thing that is not key text.
//
// It reads each part of the input a fixed number of times: a scan never passes
// another marker, so the text two markers read overlaps only between them.

const (
	privateKeyRuleID      = "private_key_block"
	privateKeyPlaceholder = "<PRIVATE_KEY>"
)

// privateKeyBlockPattern matches the lines that mark a private key. SSH2 files
// write their markers with four hyphens and a space. The key types are listed,
// because a repeat makes the pattern several times slower to compile. Of the
// PuTTY lines it takes the first character of the value, and the scan the rest.
var privateKeyBlockPattern = regexp.MustCompile(`(?:-----|---- )(?:BEGIN|END) (?:(?:RSA|EC|DSA|ED25519|OPENSSH|PGP|TSS2|(?:SSH2 )?ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?(?:-----| ----)|PuTTY-User-Key-File-[0-9]|Private-(?:Lines|MAC|Hash): [0-9a-f]`)

// Limits of the scan.
const (
	// keyLineMinRunes is the length from which a run of base64 characters is
	// key text without looking at what surrounds it.
	keyLineMinRunes = 16
	// keyLineCertainRunes is the length from which it is key text even when it
	// holds only capitals.
	keyLineCertainRunes = 40
	// lineNumberMaxDigits is the longest run of digits read as a line number.
	lineNumberMaxDigits = 7
	// linePrefixMaxBytes is the longest text in front of a marker that is
	// looked for in front of the other lines too.
	linePrefixMaxBytes = 256
	// keyHeaderMaxBytes is the longest header line inside a key.
	keyHeaderMaxBytes = 1024
	// markerHyphens is the shortest run of hyphens of a marker.
	markerHyphens = 4
)

// knownKeyHeaders are the header lines of the formats: RFC 1421, OpenPGP and
// RFC 4716. In a key that is cut off only these are taken for a header, because
// any other "Word: text" can be the message that follows.
var knownKeyHeaders = []string{"Proc-Type", "DEK-Info", "Version", "Comment", "Hash", "Charset", "MessageID", "Subject", "Content-Domain"}

// privateKeyValues is the valueFinder of the rule.
func privateKeyValues(matched, input string, offset int) []valueSpan {
	end := offset + len(matched)
	marker := strings.TrimLeft(matched, "- ")
	var span valueSpan
	switch {
	case strings.HasPrefix(marker, "BEGIN"):
		span = valueSpan{start: offset, end: keyTextAfter(input, offset, end, true)}
	case strings.HasPrefix(marker, "END"):
		start := keyTextBefore(input, offset, end)
		if start == offset {
			// An END line with no key text in front of it says nothing.
			return nil
		}
		span = valueSpan{start: start, end: end}
	case strings.HasPrefix(marker, "PuTTY"):
		// Only the first line. The public half of the file follows it.
		span = valueSpan{start: offset, end: end}
	case strings.HasPrefix(marker, "Private-Lines"):
		for end < len(input) && '0' <= input[end] && input[end] <= '9' {
			end++
		}
		stop := keyTextAfter(input, offset, end, false)
		if stop == end {
			return nil
		}
		span = valueSpan{start: offset, end: stop}
	default:
		// The checksum. Its value says whether this is one.
		if end = keyEndMarker(input, offset); end == 0 {
			return nil
		}
		span = valueSpan{start: keyTextBefore(input, offset, end), end: end}
	}
	span.construct = span.start
	return []valueSpan{span}
}

// lineFrame is what stands around a marker on its line, when it is short enough
// to stand around the other lines too: "12\t", "> ", "key.pem:3:", the date of a
// log line, the sign "cat -e" puts at a line end, or an echo command.
type lineFrame struct {
	prefix, suffix string
}

func frameOf(input string, start, end int) lineFrame {
	return lineFrame{prefix: linePrefix(input, start), suffix: lineSuffix(input, end)}
}

// keyTextAfter returns where the key that starts with the marker input[start:end]
// ends. A key that reaches its END line may hold anything a line of a key can
// be, however short. One that does not is cut off, and is read more strictly.
func keyTextAfter(input string, start, end int, headers bool) int {
	frame := frameOf(input, start, end)
	if stop, closed := scanKeyText(input, end, frame, headers, true); closed {
		return stop
	}
	stop, _ := scanKeyText(input, end, frame, headers, false)
	return stop
}

// scanKeyText reads key text forward from pos and returns the end of the last
// piece it accepts. closed reports that it reached the end marker, which it then
// includes. With lenient set it accepts what is key text only if the key is
// closed, and the caller must drop a result that is not.
func scanKeyText(input string, pos int, frame lineFrame, headers, lenient bool) (end int, closed bool) {
	end = pos
	previousLong := true // the marker counts as a full line
	inBody := false      // a piece of key text was accepted
	lineStart := false   // no piece since the last line end
	loneWord := false    // the line so far is one piece that could be a word
	shortLast := false   // a cut-off last line was accepted
	for {
		gap := skipKeyGap(input, pos, frame, lineStart || pos == end && !inBody, lenient)
		pos = gap.end
		if gap.lineEnds > 0 {
			lineStart, loneWord = true, false
		}
		if stop := keyEndMarker(input, pos); stop > 0 {
			return stop, true
		}
		if headers && !inBody && lineStart {
			if stop := keyHeaderEnd(input, pos, gap.escape, lenient); stop > 0 {
				pos = stepForward(pos, stop-pos)
				end = pos
				continue
			}
		}
		piece := readKeyPiece(input, pos)
		if piece.runes == 0 || pos >= len(input) || atMarkerName(input, pos) {
			return end, false
		}
		sameLine := !lineStart && inBody
		lineStart = false
		switch {
		case piece.isKeyLine():
			if loneWord && lenient {
				return end, false
			}
			previousLong, shortLast = true, false
		case lenient:
			// Without its neighbours a short piece can be a word. A line of
			// two of them is prose.
			if piece.isWord() && (sameLine && !previousLong || loneWord || !endsLine(input, piece.end, frame.suffix)) {
				return end, false
			}
			loneWord = piece.isWord()
			previousLong = false
		default:
			if !previousLong || shortLast || piece.isWord() || !piece.padded && !endsLine(input, piece.end, frame.suffix) {
				return end, false
			}
			previousLong, shortLast = false, true
		}
		inBody = true
		pos = stepForward(pos, piece.end-pos)
		end = pos
	}
}

// keyTextBefore returns where the key text in front of the marker at start
// begins, or start when there is none. It serves a key whose BEGIN line is
// missing, and the second half of one whose middle was cut out.
//
// It goes back line by line and reads each line forward. Up to two short lines
// can stand in front of the marker: the end of the key and a PGP checksum. The
// line at the top can be short too, when the cut went through it.
func keyTextBefore(input string, start, end int) int {
	begin := start
	lineStart, more := keyLineStart(input, start)
	line := readKeyLine(input, lineStart, start, lineFrame{})
	frame := lineFrame{suffix: lineSuffix(input, end)}
	switch {
	case line.full:
		begin = line.start
	case line.tail < start:
		begin = line.tail
	case !line.blank:
		// Other text in front of the marker: the other lines may have it too.
		frame.prefix = linePrefix(input, start)
	}
	short, blanks := 0, 0
	for more && (line.whole || begin == start) {
		lineEnd := keyLineBreakBefore(input, lineStart)
		lineStart, more = keyLineStart(input, lineEnd)
		line = readKeyLine(input, lineStart, lineEnd, frame)
		switch {
		case line.blank:
			if blanks++; blanks > 2 {
				return begin
			}
			continue
		case line.full:
			begin = line.start
		case !line.single || line.word && begin != start && short == 0:
			return begin
		case begin != start && short == 0:
			return line.start
		case short == 2:
			return begin
		default:
			short++
			if !line.word {
				begin = line.start
			}
			blanks = 0
			line.whole = true
			continue
		}
		short, blanks = 0, 0
		if !line.whole {
			return begin
		}
	}
	return begin
}

// keyLine is what one line holds. start is where its last run of key text
// begins.
type keyLine struct {
	start int
	// tail is where a piece starts that is short, but surely no word, and ends
	// the line.
	tail int
	// full: the line ends in key text that is long enough to be sure of.
	full bool
	// whole: nothing but key text and what tools print around it.
	whole bool
	// blank: no text. single: one short piece, which word says looks like one.
	blank, single, word bool
}

func readKeyLine(input string, from, to int, frame lineFrame) keyLine {
	input = input[:to]
	pos := skipLinePrefix(input, from, frame.prefix)
	line := keyLine{start: to, tail: to, whole: true, blank: true}
	pieces, atStart := 0, pos == from
	for {
		pos = skipKeyGap(input, pos, lineFrame{suffix: frame.suffix}, atStart, false).end
		if pos >= to {
			break
		}
		atStart = false
		line.blank, line.tail = false, to
		piece := readKeyPiece(input, pos)
		if piece.runes > 0 && !piece.isWord() && (piece.padded || piece.runes >= keyLineMinRunes/2) {
			line.tail = pos
		}
		pieces++
		switch {
		case piece.isKeyLine():
			if !line.full {
				line.start = pos
			}
			line.full = true
		case piece.runes > 0 && line.full && !piece.isWord():
			// The short end of the key on the same line.
		case piece.runes > 0 && pieces == 1:
			line.start, line.word = pos, piece.isWord()
		default:
			line.full, line.whole = false, false
			line.start = to
		}
		width := piece.end - pos
		if width == 0 {
			_, width = nextKeyRune(input, pos)
		}
		pos = stepForward(pos, width)
	}
	line.single = pieces == 1 && !line.full && line.whole
	if line.full && pieces > 1 && line.start != to {
		// A word in front of the first full piece is not key text.
		line.whole = line.whole && !line.word
	}
	return line
}

// keyLineStart returns where the line that ends at pos starts, and whether a
// line end is in front of it. Another marker in the line also ends the search,
// so that many on one line are not read again and again.
func keyLineStart(input string, pos int) (start int, more bool) {
	for pos > 0 {
		r, width := previousKeyRune(input, pos)
		if r == '\n' || r == '\r' {
			return pos, true
		}
		switch r {
		case '-':
			// An escaped hyphen is none of a marker, and keeps its own width.
			run := pos - len(strings.TrimRight(input[:pos], "-"))
			if run >= markerHyphens {
				return pos, false
			}
			width = max(width, run)
		case 'P':
			if atMarkerName(input, pos-width) {
				return pos, false
			}
		}
		pos = stepBack(pos, width)
	}
	return 0, false
}

// keyLineBreakBefore returns the start of the line end that ends at pos.
func keyLineBreakBefore(input string, pos int) int {
	r, width := previousKeyRune(input, pos)
	pos = stepBack(pos, width)
	if r == '\n' {
		for pos > 0 {
			if r, width = previousKeyRune(input, pos); r != '\r' {
				break
			}
			pos = stepBack(pos, width)
		}
	}
	return pos
}

// keyPiece is a run of base64 characters that ends at end. humps counts the
// capitals after a small letter. The counts leave out padding. setting is set
// when text follows the padding: "name=value" is no base64. Only the checksum
// of a PGP key starts with the sign.
type keyPiece struct {
	end                               int
	runes, uppers, lowers, digits     int
	signs, humps, hexOnly             int
	lastLower, padded, ended, setting bool
	last                              rune // the character read last
	unnamed                           bool
}

func (p *keyPiece) add(r rune) {
	letter := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' && (p.last < 'A' || p.last > 'Z')
	digit := '0' <= p.last && p.last <= '9'
	p.unnamed = p.unnamed || r == '+' || r == '=' || letter && digit || !letter && 'A' <= r && r <= 'Z'
	p.last = r
	switch {
	case r == '=':
		p.padded, p.ended = true, p.runes > p.signs // not after a diff sign
		return
	case p.ended && r != '+' && r != '/':
		p.setting = true
		return
	case 'A' <= r && r <= 'Z':
		p.uppers++
		if p.lastLower {
			p.humps++
		}
		if r <= 'F' {
			p.hexOnly++
		}
	case 'a' <= r && r <= 'z':
		p.lowers++
		if r <= 'f' {
			p.hexOnly++
		}
	case '0' <= r && r <= '9':
		p.digits++
		p.hexOnly++
	default:
		p.signs++
	}
	p.lastLower = 'a' <= r && r <= 'z'
	p.runes++
}

// isKeyLine reports whether the piece is key text on its own. Base64 of random
// bytes this long holds capitals and small letters. A path or a long name does
// too rarely in that mix, and a hash holds no letter past f.
func (p *keyPiece) isKeyLine() bool {
	switch {
	case p.runes < keyLineMinRunes, p.setting:
		return false
	case p.lowers == 0 || p.uppers == 0:
		// A hash, or a path. Longer than those, it is a made-up key.
		return p.runes >= keyLineCertainRunes && p.hexOnly < p.runes && (p.signs == 0 || p.uppers > 0)
	case p.signs >= 2 && p.digits == 0 && p.uppers*4 < p.runes:
		return false // a path
	}
	return !p.isWord()
}

// isName reports whether the piece is built like the name of a file or a type:
// words that start with one capital at most, with digits at their end only, and
// slashes between them. Random text this long almost never is.
func (p *keyPiece) isName() bool { return p.runes >= keyLineMinRunes && !p.unnamed }

// isWord reports whether the piece reads as a word, a name in camel case or a
// path of such words, and not as a piece of a key.
func (p *keyPiece) isWord() bool {
	if p.setting || p.isName() {
		return true
	}
	if p.digits > 0 || p.padded {
		return p.lowers == 0 && p.uppers == 0 && !p.padded
	}
	if p.lowers == 0 || p.uppers == 0 {
		return true
	}
	// The longer the piece, the fewer capitals a name has and the less often
	// random text has no digit. A line of a key is longer than any name but one
	// that isName knows.
	switch {
	case p.runes >= keyLineCertainRunes:
		return false
	case p.runes >= keyLineMinRunes:
		return p.uppers*4 <= p.runes
	}
	return p.uppers*3 <= p.runes && p.humps*4 <= p.runes
}

func (p *keyPiece) isLineNumber() bool {
	return p.digits == p.runes && !p.padded && p.runes > 0 && p.runes <= lineNumberMaxDigits
}

func isKeyRune(r rune) bool {
	return 'A' <= r && r <= 'Z' || 'a' <= r && r <= 'z' || '0' <= r && r <= '9' || r == '+' || r == '/' || r == '='
}

func readKeyPiece(input string, pos int) keyPiece {
	piece := keyPiece{end: pos}
	for piece.end < len(input) {
		r, width := nextKeyRune(input, piece.end)
		if !isKeyRune(r) {
			break
		}
		piece.add(r)
		piece.end = stepForward(piece.end, width)
	}
	return piece
}

// stepForward and stepBack move the scan by width bytes, and by one when width is
// not positive. Every loop of this file whose step is computed moves with them,
// so a wrong width can make the scan read a text wrong and never stand still.
func stepForward(pos, width int) int { return pos + max(width, 1) }

func stepBack(pos, width int) int { return pos - max(width, 1) }

// nextKeyRune returns the character at pos and its width in input. An escape
// sequence is one character, with any number of backslashes in front of it, so
// JSON text inside JSON text reads like the text itself.
func nextKeyRune(input string, pos int) (rune, int) {
	c := input[pos]
	if c < utf8.RuneSelf && c != '\\' {
		return rune(c), 1
	}
	if c != '\\' {
		return utf8.DecodeRuneInString(input[pos:])
	}
	next := pos
	for next < len(input) && input[next] == '\\' {
		next++
	}
	if next == len(input) {
		return '\\', next - pos
	}
	if r := simpleEscape(input[next]); r != 0 {
		return r, next + 1 - pos
	}
	if input[next] == 'u' && next+5 <= len(input) {
		if r, ok := hexRune(input[next+1 : next+5]); ok {
			return r, next + 5 - pos
		}
	}
	return '\\', next - pos
}

// previousKeyRune is nextKeyRune for the character that ends at pos.
func previousKeyRune(input string, pos int) (rune, int) {
	c := input[pos-1]
	slashes := func(before int) int {
		start := before
		for start > 0 && input[start-1] == '\\' {
			start--
		}
		return before - start
	}
	if c == '\\' {
		return '\\', slashes(pos)
	}
	if r := simpleEscape(c); r != 0 {
		if n := slashes(pos - 1); n > 0 {
			return r, n + 1
		}
	}
	if pos >= 6 && input[pos-5] == 'u' {
		if n := slashes(pos - 5); n > 0 {
			if r, ok := hexRune(input[pos-4 : pos]); ok {
				return r, n + 5
			}
		}
	}
	if c < utf8.RuneSelf {
		return rune(c), 1
	}
	return utf8.DecodeLastRuneInString(input[:pos])
}

// simpleEscape returns the character a backslash and c stand for, or zero.
func simpleEscape(c byte) rune {
	switch c {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case '"', '\'', '/':
		return rune(c)
	}
	return 0
}

func hexRune(digits string) (rune, bool) {
	var r rune
	for i := range len(digits) {
		c := lowerASCII(digits[i])
		switch {
		case '0' <= c && c <= '9':
			r = r<<4 | rune(c-'0')
		case 'a' <= c && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		default:
			return 0, false
		}
	}
	return r, true
}

// keyGap is what lies between two pieces of key text.
type keyGap struct {
	end      int
	lineEnds int
	// escape is how many backslashes the last line end was written with.
	escape int
}

// skipKeyGap skips what tools and people put between the pieces of a key: line
// ends, spaces, and at the start of a line a quote mark, a comment sign, a diff
// sign, a line number or the text that also stands in front of the marker, and
// at the end of a line the text that also stands after it.
func skipKeyGap(input string, pos int, frame lineFrame, lineStart, lenient bool) keyGap {
	gap := keyGap{end: skipLineSuffix(input, pos, frame.suffix)}
	for gap.end < len(input) {
		if lineStart && gap.lineEnds > 0 {
			if after := skipLinePrefix(input, gap.end, frame.prefix); after > gap.end {
				gap.end = stepForward(gap.end, skipLineSuffix(input, after, frame.suffix)-gap.end)
				lineStart = false
				continue
			}
			if after := skipLineSuffix(input, gap.end, frame.suffix); after > gap.end {
				gap.end = stepForward(gap.end, after-gap.end) // an empty line
				continue
			}
		}
		r, width := nextKeyRune(input, gap.end)
		switch {
		case r == '\n':
			gap.lineEnds++
			gap.escape = backslashes(input[gap.end:])
			lineStart = true
		case r == '\r':
			// A carriage return ends a line unless a line feed does it.
			if next := gap.end + width; next == len(input) || !startsWithLineFeed(input[next:]) {
				gap.lineEnds++
				gap.escape = backslashes(input[gap.end:])
				lineStart = true
			}
		case r == '<' || r == '&':
			// Markup between the lines, as in a page that shows the key.
			markup, lineBreak := markupWidth(input[gap.end:])
			if markup == 0 {
				return gap
			}
			if width = markup; lineBreak {
				gap.lineEnds++
				lineStart = true
			}
		case r == '\x1b':
			width = terminalCodeWidth(input[gap.end:], width)
		case r == '-':
			// One hyphen is a diff sign or a list. More start a marker. An
			// escaped one is none of a marker, and keeps its own width.
			run := len(input[gap.end:]) - len(strings.TrimLeft(input[gap.end:], "-"))
			if run >= markerHyphens {
				gap.end += markerOffset(input[gap.end:], run)
				return gap
			}
			width = max(width, run)
		case r == '+' || r == '/':
			// A sign apart from any text joins or comments out a line.
			piece := readKeyPiece(input, gap.end)
			if piece.signs != piece.runes || piece.runes > 3 || piece.padded || piece.end < len(input) && !isGapRune(input, piece.end, lenient) {
				return gap
			}
			width = piece.end - gap.end
		case '0' <= r && r <= '9' && (lineStart || gap.lineEnds > 0 && gap.end == pos):
			after := skipLineNumber(input, gap.end)
			if after == gap.end {
				return gap
			}
			width = after - gap.end
			lineStart = false
		case !isKeyGapRune(r, lenient):
			return gap
		}
		gap.end = stepForward(gap.end, width)
	}
	return gap
}

// isKeyGapRune reports whether r can stand between two pieces of key text.
// Dots are the placeholder of an example, which only a closed key can hold.
func isKeyGapRune(r rune, lenient bool) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\v', '\f', '\u00a0', '\ufeff', '\u200b',
		'"', '\'', '`', ',', ';', '\\', '>', '|', '#', '*', '(', ')', '\u2502', '\u2192':
		return true
	case '.', '\u2026':
		return lenient
	}
	return false
}

func isGapRune(input string, pos int, lenient bool) bool {
	r, _ := nextKeyRune(input, pos)
	return isKeyGapRune(r, lenient)
}

func backslashes(input string) int { return len(input) - len(strings.TrimLeft(input, `\`)) }

func startsWithLineFeed(input string) bool {
	r, _ := nextKeyRune(input, 0)
	return r == '\n' || r == '\r'
}

// endsLine reports whether nothing that belongs to a sentence follows pos on
// its line. A cut-off line ends at the end of the text or in front of a notice
// such as "...".
func endsLine(input string, pos int, suffix string) bool {
	pos = skipLineSuffix(input, pos, suffix)
	for pos < len(input) {
		r, width := nextKeyRune(input, pos)
		switch r {
		case ' ', '\t', '"', '\'', '`', ',', ';', '\\':
			pos = stepForward(pos, width)
		case '\n', '\r', '.', '\u2026', '[', ']', '}', ')', '<', '-', '|', '\u2502':
			return true
		default:
			return false
		}
	}
	return true
}

// skipLineNumber skips a line number and the sign after it: "12\t", "12 ",
// "12:", "12|", "12-", "12." and "12)" and the arrow some tools print. It
// returns pos when the digits are not a line number.
func skipLineNumber(input string, pos int) int {
	piece := readKeyPiece(input, pos)
	if !piece.isLineNumber() || piece.end == len(input) {
		return pos
	}
	r, width := nextKeyRune(input, piece.end)
	switch r {
	case ':', '.', ')', '-', '|', '\u2502', '\u2192', '\t', ' ':
		return piece.end + width
	}
	return pos
}

// linePrefix returns what stands in front of the marker at start on its line,
// when it is short enough to be a prefix the other lines have too: "12\t",
// "> ", "key.pem:3:" or the date of a log line.
func linePrefix(input string, start int) string {
	begin := start
	for begin > 0 && start-begin <= linePrefixMaxBytes {
		r, width := previousKeyRune(input, begin)
		if r == '\n' || r == '\r' {
			break
		}
		begin = stepBack(begin, width)
	}
	if start-begin > linePrefixMaxBytes || strings.TrimSpace(input[begin:start]) == "" {
		return ""
	}
	return input[begin:start]
}

// skipLinePrefix returns the position after prefix at pos, or pos. Digits stand
// for any digits and spaces for any number of spaces, because a line number and
// a date change from line to line.
func skipLinePrefix(input string, pos int, prefix string) int {
	if prefix == "" {
		return pos
	}
	at, i := pos, 0
	for i < len(prefix) {
		class := prefixClass(prefix[i])
		if class == nil {
			// grep writes ":" after the name and number of a line that matched
			// and "-" after those of the lines around it.
			if at == len(input) || input[at] != prefix[i] && (!isGrepSign(prefix[i]) || !isGrepSign(input[at])) {
				return pos
			}
			at, i = at+1, i+1
			continue
		}
		matched := at
		for at < len(input) && class(input[at]) {
			at++
		}
		for i < len(prefix) && class(prefix[i]) {
			i++
		}
		if at == matched && i < len(prefix) && prefix[i-1] != ' ' {
			return pos
		}
	}
	return at
}

// lineSuffix returns what stands after the marker that ends at end on its line,
// when it is short and holds no key text: a key can be written on one line.
func lineSuffix(input string, end int) string {
	stop := end
	for stop < len(input) && stop-end <= linePrefixMaxBytes {
		r, width := nextKeyRune(input, stop)
		if r == '\n' || r == '\r' {
			break
		}
		if piece := readKeyPiece(input, stop); piece.isKeyLine() || r == '-' && strings.HasPrefix(input[stop:], "----") {
			return ""
		} else if piece.end > stop {
			width = piece.end - stop
		}
		stop = stepForward(stop, width)
	}
	if stop-end > linePrefixMaxBytes || strings.TrimSpace(input[end:stop]) == "" {
		return ""
	}
	return input[end:stop]
}

// skipLineSuffix returns the position after suffix at pos when the line ends
// there, or pos. A sign the suffix starts with can have been read as the last
// character of the key text, as the "+" of "+}".
func skipLineSuffix(input string, pos int, suffix string) int {
	if suffix == "" {
		return pos
	}
	for _, text := range []string{suffix, strings.TrimLeft(suffix, "+/=")} {
		after := pos + len(text)
		if !strings.HasPrefix(input[pos:], text) {
			continue
		}
		if after == len(input) {
			return after
		}
		if r, _ := nextKeyRune(input, after); r == '\n' || r == '\r' {
			return after
		}
	}
	return pos
}

func isGrepSign(c byte) bool { return c == ':' || c == '-' }

func prefixClass(c byte) func(byte) bool {
	switch {
	case '0' <= c && c <= '9':
		return func(c byte) bool { return '0' <= c && c <= '9' }
	case c == ' ':
		return func(c byte) bool { return c == ' ' }
	}
	return nil
}

// terminalCodeWidth returns the length of the terminal color code input starts
// with. escape is the length of its first character, which can be written as an
// escape itself.
func terminalCodeWidth(input string, escape int) int {
	if escape >= len(input) || input[escape] != '[' {
		return escape
	}
	for i := escape + 1; i < len(input) && i < escape+16; i++ {
		if c := input[i]; '@' <= c && c <= '~' {
			return i + 1
		}
	}
	return escape
}

// markupWidth returns the length of the HTML tag or character reference that
// input starts with, or zero, and whether it is a line break. Both can be
// escaped: Go and others write "<" as an escape inside JSON.
func markupWidth(input string) (width int, lineBreak bool) {
	var decoded strings.Builder
	var ends []int // where each decoded byte ends in input
	for at := 0; at < len(input) && decoded.Len() < markerMaxBytes; {
		r, runeWidth := nextKeyRune(input, at)
		at = stepForward(at, runeWidth)
		size, _ := decoded.WriteRune(r)
		for range size {
			ends = append(ends, at)
		}
		if r == '>' || r == ';' {
			break
		}
	}
	found := markupPattern.FindString(decoded.String())
	if found == "" {
		return 0, false
	}
	return ends[len(found)-1], strings.HasPrefix(found, "<br")
}

// markerOffset returns where in a run of hyphens the marker starts, so that a
// diff sign in front of it is not taken for a part of it.
func markerOffset(input string, run int) int {
	if run > markerHyphens+1 && run < len(input) {
		return run - markerHyphens - 1
	}
	return 0
}

var (
	keyEndPattern        = regexp.MustCompile(`\A(?:-{4,5} ?END (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)? ?-{4,5}|Private-(?:MAC|Hash): [0-9a-f]{40,64})`)
	keyHeaderNamePattern = regexp.MustCompile(`\A[A-Za-z][A-Za-z0-9-]{0,40}: ?`)
	markupPattern        = regexp.MustCompile(`\A(?:</?[a-z][a-z0-9]{0,9}(?: [a-z][^<>\n]{0,80})?/?>|&(?:quot|#34|#39|#x27|gt|nbsp|#10|#13|#xa|#xA);)`)
	markerNamePattern    = regexp.MustCompile(`\A(?:Private-(?:Lines|MAC|Hash)|PuTTY-User-Key-File|Public-Lines)`)
)

// markerMaxBytes bounds the text an anchored marker pattern has to read.
const markerMaxBytes = 128

func keyEndMarker(input string, pos int) int {
	if pos >= len(input) || input[pos] != '-' && input[pos] != 'P' {
		return 0
	}
	if loc := keyEndPattern.FindStringIndex(input[pos:min(len(input), pos+markerMaxBytes)]); loc != nil {
		return pos + loc[1]
	}
	return 0
}

func atMarkerName(input string, pos int) bool {
	return input[pos] == 'P' && markerNamePattern.MatchString(input[pos:min(len(input), pos+markerMaxBytes)])
}

// keyHeaderEnd returns the end of the header line at pos, or zero. A header
// ends with its line, and with the next space when the key is on one line.
//
// escape is how many backslashes the line end in front of it was written with.
// A header of a key that is cut off also ends with the string literal it is in.
func keyHeaderEnd(input string, pos, escape int, lenient bool) int {
	if pos >= len(input) || atMarkerName(input, pos) {
		return 0
	}
	window := input[pos:runeBoundaryBefore(input, min(len(input), pos+keyHeaderMaxBytes))]
	loc := keyHeaderNamePattern.FindStringIndex(window)
	if loc == nil {
		return 0
	}
	name, _, _ := strings.Cut(window[:loc[1]], ":")
	if !lenient && !slices.Contains(knownKeyHeaders, name) {
		return 0
	}
	word, quoted := 0, false
	for at := loc[1]; ; {
		if at >= len(window) {
			if pos+len(window) == len(input) && word == 0 {
				return len(input)
			}
			break
		}
		r, width := nextKeyRune(window, at)
		if r == '\n' || r == '\r' {
			return pos + at
		}
		if r == '-' && strings.HasPrefix(window[at:], "----") {
			break
		}
		if r == '"' && !lenient && backslashes(window[at:]) < escape {
			// A quote with fewer backslashes than the line ends of the literal
			// closes it, unless the header itself has a quoted value.
			if !quoted && endsLiteral(window[at+width:]) {
				return pos + at
			}
			quoted = !quoted
		}
		if unicode.IsSpace(r) && word == 0 && at > loc[1] {
			word = at
		}
		at = stepForward(at, width)
	}
	if word == 0 {
		return 0
	}
	return pos + word
}

// endsLiteral reports whether what follows a quote is what follows a string in
// JSON or in code.
func endsLiteral(after string) bool {
	after = strings.TrimLeft(after, " \t")
	return after == "" || strings.IndexByte(",}]):;\r\n", after[0]) >= 0
}

// settlePrivateKeys keeps a key whole where it meets the match of another rule.
// Redact applies matches from left to right and skips one that starts inside
// another, so without this step a match that covers the start of a key would
// leave the rest of it in the output, and a key would hide the end of a match
// that starts in its last line.
//
// A key that starts inside an applied match begins where that one ends. A key
// in which another match starts that ends after it is made as long as that one.
// One that lies inside another is dropped: its two markers found one key.
func (d *detectedMatches) settlePrivateKeys(input string) {
	isKey := func(i int) bool { return d.matches[i].Rule == privateKeyRuleID && d.sources[i].builtin }
	kept, applied := 0, 0
	appliedKey, moved := false, false
	for i, match := range d.matches {
		start, end := match.Offset, match.Offset+match.Length
		if isKey(i) {
			if end <= applied && appliedKey {
				continue
			}
			if start < applied && end > applied {
				start, moved = applied, true
			}
			if start >= applied {
				for j := i + 1; j < len(d.matches) && d.matches[j].Offset < end; j++ {
					end = max(end, d.matches[j].Offset+d.matches[j].Length)
				}
			}
			match.Offset, match.Length, match.MatchedText = start, end-start, input[start:end]
		}
		if start >= applied {
			applied, appliedKey = end, isKey(i)
		}
		d.matches[kept], d.sources[kept] = match, d.sources[i]
		kept++
	}
	d.matches, d.sources = d.matches[:kept], d.sources[:kept]
	if moved {
		sortMatches(d)
	}
}

// replacePrivateKeys replaces every private key in s. It serves the recovery
// path, which cannot apply the pattern alone: that would leave the key and
// remove the line that shows there is one. When the scan itself fails, nothing
// of s is kept.
func replacePrivateKeys(s string) (output string) {
	defer func() {
		if recover() != nil {
			output = "<REDACTED>"
		}
	}()
	var out strings.Builder
	cursor := 0
	for _, span := range privateKeySpans(s) {
		out.WriteString(s[cursor:span.start])
		out.WriteString(privateKeyPlaceholder)
		cursor = span.end
	}
	out.WriteString(s[cursor:])
	return out.String()
}

// privateKeySpans returns the private keys of s in order, none overlapping.
func privateKeySpans(s string) []valueSpan {
	var spans []valueSpan
	cursor := 0
	for _, loc := range privateKeyBlockPattern.FindAllStringIndex(s, -1) {
		for _, span := range privateKeyValues(s[loc[0]:loc[1]], s, loc[0]) {
			if span.end <= cursor {
				continue
			}
			span.start = max(cursor, span.start)
			spans = append(spans, span)
			cursor = span.end
		}
	}
	return spans
}

// replacePrivateKeyLines replaces the private keys that go over more than one
// string of a JSON array, as in the lines of a patch or of a file that an agent
// read. Only one of those strings holds the marker, so read one by one the
// others look like any base64. It returns the array itself when there is no
// such key, and the number of keys. Each string keeps its place in the array.
func replacePrivateKeyLines(array []any) (lines []any, keys int) {
	gate := ruleGates[privateKeyBlockPattern]
	marked := false
	for _, element := range array {
		if text, ok := element.(string); ok && admits(gate, text) {
			marked = true
			break
		}
	}
	if !marked || len(array) < 2 {
		return array, 0
	}
	// Anything but a string stands as an empty line.
	texts, starts := make([]string, len(array)), make([]int, len(array))
	size := 0
	for i, element := range array {
		texts[i], _ = element.(string)
		starts[i] = size
		size += len(texts[i]) + 1
	}
	lines = slices.Clone(array)
	first := 0
	for _, span := range privateKeySpans(strings.Join(texts, "\n")) {
		for first < len(array) && starts[first]+len(texts[first]) <= span.start {
			first++
		}
		if first == len(array) || span.end <= starts[first]+len(texts[first]) {
			continue // a key in one string is found when that string is read
		}
		keys++
		for i := first; i < len(array) && starts[i] < span.end; i++ {
			text, isText := lines[i].(string)
			if !isText || texts[i] == "" {
				continue
			}
			// Another key may have ended in this string, which moved its text.
			// Count from the end, which has not changed.
			from := max(0, span.start-starts[i])
			to := min(len(texts[i]), span.end-starts[i])
			lines[i] = text[:len(text)-(len(texts[i])-from)] + privateKeyPlaceholder + texts[i][to:]
		}
	}
	return lines, keys
}
