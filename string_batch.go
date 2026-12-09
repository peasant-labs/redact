package redact

import (
	"sort"
	"strconv"
	"sync"
)

// The batched prefilter reads the decoded string leaves of one JSON value
// together and answers every rule gate from a single pass. It decides what to
// look at, never what to redact: a rule it admits is still verified by its
// pattern, FilterFn and value finder on the leaf it was admitted for.
//
// A rule budget is dominated by rules that cannot match a given value. One
// multi-pattern pass replaces the per-rule read of every leaf with one read of
// all the leaves. The admission set is built so that a leaf keeps every rule the
// per-rule gate would admit: the pass may admit a rule that does not match, but
// it never drops a possible match.

// leafSpan names one decoded string leaf of a JSON value. field is the JSON
// path from the root, and start and end bound the leaf's bytes in the joined
// batch buffer.
type leafSpan struct {
	entry int
	field string
	start int
	end   int
}

// candidate is one gate that the batch admits for one leaf. ruleID is the rule
// the gate belongs to; entry, field and the span name the leaf that may hold a
// match.
type candidate struct {
	ruleID string
	entry  int
	field  string
	start  int
	end    int
}

// batchFacts records what one batched pass found: the gate literals seen
// anywhere in the batch, and the bytes each leaf holds.
type batchFacts struct {
	literals map[string]bool
	bytes    []byteSet
}

// literalRef names one required literal of one gate: the gate's slot in the
// pass and the literal's index in that gate's required literals.
type literalRef struct {
	slot    int32
	literal int32
}

// ahoCorasick is a dense multi-pattern automaton. Every state carries a full
// byte transition row, so a scan costs one indexed load per byte. Outputs name
// the literals that end at the state, including those of its failure links.
type ahoCorasick struct {
	next  []int32
	out   [][]literalRef
	fail  []int32
	queue []int32
}

func newAhoCorasick() *ahoCorasick {
	return &ahoCorasick{next: make([]int32, 256), out: make([][]literalRef, 1)}
}

func (a *ahoCorasick) add(word string, ref literalRef) {
	state := int32(0)
	for i := 0; i < len(word); i++ {
		b := int32(word[i])
		child := a.next[int(state)*256+int(b)]
		if child == 0 {
			child = int32(len(a.out))
			a.next = append(a.next, make([]int32, 256)...)
			a.out = append(a.out, nil)
			a.next[int(state)*256+int(b)] = child
		}
		state = child
	}
	a.out[state] = append(a.out[state], ref)
}

// build resolves every missing transition to its failure state and copies the
// outputs of failure links, so a scan needs no failure walk.
func (a *ahoCorasick) build() {
	states := len(a.out)
	a.fail = make([]int32, states)
	for b := 0; b < 256; b++ {
		if child := a.next[b]; child != 0 {
			a.queue = append(a.queue, child)
		}
	}
	for head := 0; head < len(a.queue); head++ {
		state := a.queue[head]
		fail := a.fail[state]
		a.out[state] = append(a.out[state], a.out[fail]...)
		row := int(state) * 256
		failRow := int(fail) * 256
		for b := 0; b < 256; b++ {
			if child := a.next[row+b]; child != 0 {
				a.fail[child] = a.next[failRow+b]
				a.queue = append(a.queue, child)
			} else {
				a.next[row+b] = a.next[failRow+b]
			}
		}
	}
}

// gateLiteralIndex pairs the gates of one pass with the automata over their
// required literals. undecidable marks a gate whose case-folded literal holds a
// non-ASCII byte: simple folding over such a byte cannot be answered by folding
// the buffer byte by byte, so that gate is always admitted.
type gateLiteralIndex struct {
	gates       []ruleGate
	undecidable []bool
	exact       *ahoCorasick
	folded      *ahoCorasick
}

// buildGateLiteralIndex builds the automata for one gate list. Gates and
// literals keep the order they are given, so the result is deterministic.
func buildGateLiteralIndex(gates []ruleGate) *gateLiteralIndex {
	index := &gateLiteralIndex{
		gates:       gates,
		undecidable: make([]bool, len(gates)),
		exact:       newAhoCorasick(),
		folded:      newAhoCorasick(),
	}
	for slot, gate := range gates {
		for literalIndex, literal := range gate.requiredLiterals {
			ref := literalRef{slot: int32(slot), literal: int32(literalIndex)}
			if !gate.foldCase {
				index.exact.add(literal, ref)
				continue
			}
			if !isASCII(literal) {
				index.undecidable[slot] = true
				continue
			}
			index.folded.add(lowerASCIIString(literal), ref)
		}
	}
	index.exact.build()
	index.folded.build()
	return index
}

// builtinGateLiterals is the automaton over the reviewed built-in gates. It is
// built once, from the rule table order, so the pass reads the same gates the
// per-rule path reads.
var builtinGateLiterals = sync.OnceValue(func() *gateLiteralIndex {
	gates := make([]ruleGate, 0, len(ruleGates))
	for _, rule := range Rules {
		if gate, ok := ruleGates[rule.Pattern]; ok {
			gates = append(gates, gate)
		}
	}
	return buildGateLiteralIndex(gates)
})

// collectLeaves returns the decoded string leaves of value in tree order, with
// the JSON path of each. Object members are visited in sorted key order so the
// order is the same on every run; the redaction walk keeps its own order.
func collectLeaves(value any) ([]string, []leafSpan) {
	var values []string
	var spans []leafSpan
	var walk func(value any, field string)
	walk = func(value any, field string) {
		switch typed := value.(type) {
		case string:
			spans = append(spans, leafSpan{entry: len(values), field: field})
			values = append(values, typed)
		case []any:
			for i, elem := range typed {
				walk(elem, field+"["+strconv.Itoa(i)+"]")
			}
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				walk(typed[key], field+"."+key)
			}
		}
	}
	walk(value, "$")
	return values, spans
}

// joinLeaves copies values into one buffer separated by a sentinel byte that
// appears in no leaf, and records each leaf's span in the buffer. A sentinel
// that no leaf holds cannot join the tail of one leaf to the head of the next.
// The second result reports whether such a byte exists: when the leaves use all
// 256 byte values the caller splits the batch instead. A batch of one leaf has
// no boundary to separate, so it is joined with a zero sentinel.
func joinLeaves(values []string, spans []leafSpan) ([]byte, byte, []leafSpan, bool) {
	var present byteSet
	for _, value := range values {
		for i := 0; i < len(value); i++ {
			present[value[i]>>6] |= uint64(1) << (value[i] & 63)
		}
	}
	sentinel, free := firstAbsentByte(present)
	if len(values) <= 1 {
		free = true
	}
	size := 0
	for _, value := range values {
		size += len(value) + 1
	}
	buffer := make([]byte, 0, size)
	joined := make([]leafSpan, len(spans))
	for i, value := range values {
		joined[i] = spans[i]
		joined[i].start = len(buffer)
		buffer = append(buffer, value...)
		joined[i].end = len(buffer)
		buffer = append(buffer, sentinel)
	}
	return buffer, sentinel, joined, free
}

// firstAbsentByte returns the lowest byte value absent from set.
func firstAbsentByte(set byteSet) (byte, bool) {
	for candidate := 0; candidate < 256; candidate++ {
		if !set.contains(byte(candidate)) {
			return byte(candidate), true
		}
	}
	return 0, false
}

// leafAdmits answers one gate for one leaf from the facts the pass collected.
// It mirrors admits: the same length bound, every required class answered from
// the bytes the leaf holds, then the literal disjunction. A gate the pass cannot
// decide is admitted, never rejected.
func leafAdmits(index *gateLiteralIndex, slot, length int, present byteSet, nonASCII bool, literals []uint64) bool {
	gate := index.gates[slot]
	if gate.minMatchBytes > 0 && length < gate.minMatchBytes {
		return false
	}
	for _, class := range gate.requiredClasses {
		if !present.intersects(class) {
			return false
		}
	}
	if len(gate.requiredLiterals) == 0 {
		return true
	}
	if index.undecidable[slot] {
		return true
	}
	if gate.foldCase && nonASCII {
		// Simple case folding also maps U+212A and U+017F to 'k' and 's', which
		// an ASCII fold of the buffer cannot see. Admitting every folded gate for
		// a leaf with a non-ASCII byte keeps the pass from rejecting a match.
		return true
	}
	return literals[slot>>6]&(uint64(1)<<uint(slot&63)) != 0
}

// prefilterLeaves runs one pass over a joined leaf batch and returns the gates
// it admits for each leaf. An automaton starts at the root for every leaf, so no
// literal match spans two leaves. The byte presence and the literal hits are
// collected in the same pass over the leaf bytes.
func prefilterLeaves(buffer []byte, spans []leafSpan, gates *gateLiteralIndex) ([]candidate, batchFacts) {
	facts := batchFacts{
		literals: make(map[string]bool),
		bytes:    make([]byteSet, len(spans)),
	}
	literals := make([]uint64, (len(gates.gates)+63)/64)
	var candidates []candidate
	for i, span := range spans {
		if span.start < 0 || span.end < span.start || span.end > len(buffer) {
			continue
		}
		leaf := buffer[span.start:span.end]
		var present byteSet
		exact, folded := int32(0), int32(0)
		for _, c := range leaf {
			present[c>>6] |= uint64(1) << (c & 63)
			exact = gates.exact.next[int(exact)*256+int(c)]
			for _, ref := range gates.exact.out[exact] {
				literals[ref.slot>>6] |= uint64(1) << uint(ref.slot&63)
				facts.literals[gates.gates[ref.slot].requiredLiterals[ref.literal]] = true
			}
			folded = gates.folded.next[int(folded)*256+int(lowerASCII(c))]
			for _, ref := range gates.folded.out[folded] {
				literals[ref.slot>>6] |= uint64(1) << uint(ref.slot&63)
				facts.literals[gates.gates[ref.slot].requiredLiterals[ref.literal]] = true
			}
		}
		facts.bytes[i] = present
		nonASCII := present[2]|present[3] != 0
		for slot := range gates.gates {
			if !leafAdmits(gates, slot, len(leaf), present, nonASCII, literals) {
				continue
			}
			candidates = append(candidates, candidate{
				ruleID: gates.gates[slot].id,
				entry:  span.entry,
				field:  span.field,
				start:  span.start,
				end:    span.end,
			})
		}
		for word := range literals {
			literals[word] = 0
		}
	}
	return candidates, facts
}

// ruleAdmission is the set of active rules one string leaf may be scanned by.
// Bit i admits rules[i] of the active rule list the set was built from. A nil
// admission admits every rule, which is the behaviour of every path that does
// not batch.
type ruleAdmission []uint64

func (a ruleAdmission) admits(index int) bool {
	return a == nil || a[index>>6]&(uint64(1)<<uint(index&63)) != 0
}

// stringBatch maps a decoded string leaf to the active rules the batch admits
// for it. A leaf with no entry is scanned with every rule.
type stringBatch map[string]ruleAdmission

func (b stringBatch) admission(value string) ruleAdmission { return b[value] }

// jsonBatch runs the batched prefilter over the string leaves of value and
// returns the admission set of each distinct leaf. It returns nil when no
// filtering is possible or useful: at Maximum, where the code-block step
// rewrites a leaf before detection reads it; when no active rule has a gate;
// and when the value holds no string leaf.
func (r *DefaultRedactor) jsonBatch(value any) stringBatch {
	// Maximum rewrites code blocks through the AST anonymizer before detection,
	// so the bytes detection reads are not the decoded leaf's bytes. The batch
	// cannot answer a gate for that text, and the per-rule gates stay in force.
	if r.level == Maximum {
		return nil
	}
	active := r.activeRules()
	gated := make([]int, 0, len(active))
	for index, rule := range active {
		if _, ok := ruleGates[rule.Pattern]; ok {
			gated = append(gated, index)
		}
	}
	if len(gated) == 0 {
		return nil
	}
	values, spans := collectLeaves(value)
	if len(values) == 0 {
		return nil
	}
	candidates := r.prefilterCandidates(values, spans)
	admitted := make([][]string, len(values))
	for _, found := range candidates {
		admitted[found.entry] = append(admitted[found.entry], found.ruleID)
	}
	batch := make(stringBatch, len(values))
	for entry, leaf := range values {
		if _, seen := batch[leaf]; seen {
			continue
		}
		words := make([]uint64, (len(active)+63)/64)
		for i := range words {
			words[i] = ^uint64(0)
		}
		filtered := false
		for _, index := range gated {
			gate := ruleGates[active[index].Pattern]
			if !containsString(admitted[entry], gate.id) {
				words[index>>6] &^= uint64(1) << uint(index&63)
				filtered = true
			}
		}
		if filtered {
			batch[leaf] = ruleAdmission(words)
		}
	}
	return batch
}

// prefilterCandidates groups the leaves into batches no larger than the engine
// chunk, so the pass reads the same bounded amount the engine does, and runs one
// pass per batch.
func (r *DefaultRedactor) prefilterCandidates(values []string, spans []leafSpan) []candidate {
	chunk := r.inputPolicy().ChunkBytes
	if chunk <= 0 {
		chunk = DefaultMaxInputBytesPolicy.ChunkBytes
	}
	gates := builtinGateLiterals()
	var candidates []candidate
	for start := 0; start < len(spans); {
		end, size := start, 0
		for end < len(spans) {
			next := len(values[end]) + 1
			if end > start && size+next > chunk {
				break
			}
			size += next
			end++
		}
		candidates = append(candidates, prefilterRange(values, spans, start, end, gates)...)
		start = end
	}
	return candidates
}

// prefilterRange prefilters the leaves in [from, to). When the leaves use every
// byte value there is no free sentinel, so a batch of more than one leaf splits
// at the middle and each half is prefilted on its own.
func prefilterRange(values []string, spans []leafSpan, from, to int, gates *gateLiteralIndex) []candidate {
	buffer, _, joined, free := joinLeaves(values[from:to], spans[from:to])
	if !free {
		mid := from + (to-from)/2
		return append(
			prefilterRange(values, spans, from, mid, gates),
			prefilterRange(values, spans, mid, to, gates)...,
		)
	}
	candidates, _ := prefilterLeaves(buffer, joined, gates)
	return candidates
}

// activeRules returns the built-in and configured rules active at the
// redactor's level, in the order detection scans them. The batched prefilter
// and detection read this one list, so an admission bit names the same rule in
// both.
func (r *DefaultRedactor) activeRules() []Rule {
	active := make([]Rule, 0, len(Rules)+len(r.userRules))
	for _, rule := range Rules {
		if r.isActiveRule(rule) {
			active = append(active, rule)
		}
	}
	for _, rule := range r.userRules {
		if r.isActiveRule(rule) {
			active = append(active, rule)
		}
	}
	return active
}

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// lowerASCIIString lowercases the ASCII letters of s and leaves every other
// byte alone, so folding preserves every byte offset.
func lowerASCIIString(s string) string {
	folded := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		folded[i] = lowerASCII(s[i])
	}
	return string(folded)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
