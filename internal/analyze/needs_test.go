package analyze

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"testing"
)

func TestNeeds(t *testing.T) {
	for pattern, want := range map[string][]string{
		`/(graphql|gql)([/?]|$)`: {"raphql", "ql"}, // the parser puts the g before both
		`[a-z]*login`:            {"login"},
		`(abc)?x`:                {"x"},
		`(abc)?[xy]`:             nil,
		`(abc|)`:                 nil,
		`(abc){2,3}|d+e*`:        {"abc", "d"},
		`(?i)abc`:                nil,
	} {
		if got := needs(pattern); !slices.Equal(got, want) {
			t.Errorf("%s needs %q, want %q", pattern, got, want)
		}
	}
}

// No pattern may miss a match because of the search for texts before it.
func TestNeedsLoseNothing(t *testing.T) {
	type pattern struct {
		id    string
		re    *regexp.Regexp
		needs []string
	}
	var patterns []pattern
	for _, r := range Rules {
		if r.re != nil && r.Where != InContent {
			patterns = append(patterns, pattern{r.ID, r.re, r.needs})
		}
	}
	for _, g := range Groups {
		if g.re != nil {
			patterns = append(patterns, pattern{g.ID, g.re, g.needs})
		}
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		// Parts of two addresses give new ones that match other branches.
		a, b := lower(urlCases[random.IntN(len(urlCases))].url), lower(urlCases[random.IntN(len(urlCases))].url)
		text := a[:random.IntN(len(a)+1)] + b[random.IntN(len(b)+1):]
		for _, p := range patterns {
			if p.re.MatchString(text) && !possible(text, p.needs) {
				t.Errorf("%s matches %q, which has none of %q", p.id, text, p.needs)
			}
		}
	}
}
