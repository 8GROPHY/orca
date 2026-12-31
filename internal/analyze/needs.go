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
	return literals(re)
}

func literals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase == 0 {
			return []string{string(re.Rune)}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return literals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return literals(re.Sub[0])
		}
	case syntax.OpConcat: // the part with the longest texts tells the most
		var best []string
		for _, sub := range re.Sub {
			if l := literals(sub); shortest(l) > shortest(best) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			l := literals(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

func shortest(texts []string) int {
	if len(texts) == 0 {
		return 0
	}
	return len(slices.MinFunc(texts, func(a, b string) int { return len(a) - len(b) }))
}

// possible reports whether a text can match a pattern with these needs.
func possible(text string, needs []string) bool {
	return needs == nil || slices.ContainsFunc(needs, func(s string) bool { return strings.Contains(text, s) })
}
