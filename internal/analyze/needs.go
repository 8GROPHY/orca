package analyze

import (
	"regexp/syntax"
	"slices"
	"strings"
)

// needs returns texts of which every match of a pattern contains at least one,
// or nil if there are none. Looking for them first saves most of the work,
// because few URLs match a pattern and searching for a text is much faster.
func needs(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil // compiling the pattern reports it
	}
	best := describe(re).needs
	if telling(best) == 0 {
		return nil
	}
	slices.Sort(best)
	var out []string
	for _, t := range best { // a text that starts with another one is not needed
		if n := len(out); n == 0 || !strings.HasPrefix(t, out[n-1]) {
			out = append(out, t)
		}
	}
	return out
}

// texts says what is known about the matches of a part of a pattern.
type texts struct {
	all    []string // every match, or nil if there are too many
	starts []string // every match starts with one of them
	needs  []string // every match contains one of them
}

// Bounds for the texts of one part: a class such as [0-9] stands for its
// letters, and a class before a list of words for all combinations.
const maxLetters, maxTexts = 10, 500

func describe(re *syntax.Regexp) texts {
	one := func(all []string) texts { return texts{all, all, all} }
	unknown := []string{""}
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase == 0 {
			return one([]string{string(re.Rune)})
		}
	case syntax.OpCharClass:
		var letters []string
		for i := 0; i < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				if letters = append(letters, string(c)); len(letters) > maxLetters {
					return texts{starts: unknown}
				}
			}
		}
		if letters != nil {
			return one(letters)
		}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return one(unknown)
	case syntax.OpCapture:
		return describe(re.Sub[0])
	case syntax.OpQuest:
		if sub := describe(re.Sub[0]); sub.all != nil {
			return texts{all: append(slices.Clone(sub.all), ""), starts: unknown}
		}
	case syntax.OpPlus, syntax.OpRepeat:
		if re.Op == syntax.OpPlus || re.Min > 0 {
			sub := describe(re.Sub[0])
			return texts{starts: sub.starts, needs: sub.needs}
		}
	case syntax.OpConcat:
		return describeSequence(re.Sub)
	case syntax.OpAlternate:
		var out texts
		for i, sub := range re.Sub {
			t := describe(sub)
			if i == 0 {
				out = texts{slices.Clone(t.all), slices.Clone(t.starts), slices.Clone(t.needs)}
				continue
			}
			out.all, out.starts, out.needs = either(out.all, t.all), either(out.starts, t.starts), either(out.needs, t.needs)
		}
		if out.starts == nil {
			out.starts = unknown
		}
		return out
	}
	return texts{starts: unknown}
}

// either returns the texts of both lists, or nil if one is unknown.
func either(a, b []string) []string {
	if a == nil || b == nil || len(a)+len(b) > maxTexts {
		return nil
	}
	return append(a, b...)
}

// describeSequence puts together the parts that follow each other. Of all the
// texts that a match needs, it returns those that tell the most.
func describeSequence(parts []*syntax.Regexp) texts {
	var out texts
	run, fromStart := []string{""}, true // all texts of the parts just before
	end := func(starts []string) {
		if fromStart {
			out.starts = starts
		}
		if telling(starts) > telling(out.needs) {
			out.needs = starts
		}
		run, fromStart = []string{""}, false
	}
	for _, part := range parts {
		t := describe(part)
		if telling(t.needs) > telling(out.needs) {
			out.needs = t.needs
		}
		if next := combine(run, t.all); next != nil {
			run = next
			continue
		}
		if starts := combine(run, t.starts); starts != nil {
			end(starts)
		} else {
			end(run)
		}
	}
	if fromStart {
		out.all = run
	}
	end(run)
	return out
}

// combine returns every text of a followed by every text of b, or nil if there
// are too many or b is unknown.
func combine(a, b []string) []string {
	if b == nil || len(a)*len(b) > maxTexts {
		return nil
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

// telling is the length of the shortest text. Texts that every URL contains
// count as empty.
func telling(texts []string) int {
	least := 0
	for i, t := range texts {
		n := len(t)
		if strings.Contains("://", t) {
			n = 0
		}
		if i == 0 || n < least {
			least = n
		}
	}
	return least
}

// ruleSet is a set of positions in a list of up to 64 patterns.
type ruleSet uint64

func (s ruleSet) has(i int) bool { return s&(1<<i) != 0 }

// textIndex tells in one pass over a text which of several patterns can match
// it. Together they need several hundred texts, so looking for them one by one
// would take most of the time.
type textIndex struct {
	always ruleSet         // patterns without texts to look for
	single [1 << 8]ruleSet // the patterns that need a text of one byte
	// pairs has the longer texts by their first two bytes, and number has the
	// position in pairs, or 0 if no text starts like that.
	number [1 << 16]uint16
	pairs  [][]needed
}

type needed struct {
	text string
	set  ruleSet
}

// indexNeeds takes the needs of each pattern.
func indexNeeds(patterns [][]string) *textIndex {
	if len(patterns) > 64 {
		panic("a textIndex holds at most 64 patterns")
	}
	x := &textIndex{pairs: make([][]needed, 1)}
	for i, needs := range patterns {
		if needs == nil {
			x.always |= 1 << i
		}
		for _, t := range needs {
			if len(t) == 1 {
				x.single[t[0]] |= 1 << i
				continue
			}
			n := &x.number[uint16(t[0])<<8|uint16(t[1])]
			if *n == 0 {
				*n = uint16(len(x.pairs))
				x.pairs = append(x.pairs, nil)
			}
			list := x.pairs[*n]
			if at := slices.IndexFunc(list, func(o needed) bool { return o.text == t }); at >= 0 {
				list[at].set |= 1 << i
				continue
			}
			x.pairs[*n] = append(list, needed{t, 1 << i})
		}
	}
	return x
}

// possible returns the patterns that can match a text. The others can't.
func (x *textIndex) possible(text string) ruleSet {
	set := x.always
	for i := 0; i < len(text); i++ {
		set |= x.single[text[i]]
		if i+1 == len(text) {
			break
		}
		n := x.number[uint16(text[i])<<8|uint16(text[i+1])]
		if n == 0 {
			continue
		}
		for _, t := range x.pairs[n] {
			if t.set&^set != 0 && strings.HasPrefix(text[i:], t.text) {
				set |= t.set
			}
		}
	}
	return set
}
