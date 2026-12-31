package analyze

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func TestNeeds(t *testing.T) {
	for pattern, want := range map[string][]string{
		`/(graphql|gql)([/?]|$)`: {"/gql", "/graphql"},
		`[a-z]*login`:            {"login"},
		`[/.]logs?[.]`:           {".log.", ".logs.", "/log.", "/logs."},
		`(abc)?x`:                {"x"},
		`(abc)?[xy]`:             {"x", "y"},
		`id=[0-9]+(&|$)`:         {"id=0", "id=1", "id=2", "id=3", "id=4", "id=5", "id=6", "id=7", "id=8", "id=9"},
		`a[^/]+bcd`:              {"bcd"},
		`(abc|)`:                 nil,
		`[a-z]+`:                 nil,
		`(abc){2,3}|d+e*`:        {"abc", "d"},
		`(?i)abc`:                nil,
		// Every URL has "//" and "://", so they tell nothing.
		`//[^/?#@]*:[^/?#@]*@`:   {"@"},
		`^[a-z]+://(dev|qa)[.-]`: {"://dev-", "://dev.", "://qa-", "://qa."},
		`wss?://`:                {"ws://", "wss://"},
	} {
		if got := needs(pattern); !slices.Equal(got, want) {
			t.Errorf("%s needs %q, want %q", pattern, got, want)
		}
	}
}

// No pattern may miss a match because of the search for texts before it.
func TestNeedsLoseNothing(t *testing.T) {
	type pattern struct {
		id   string
		re   *regexp.Regexp
		find *textIndex
		at   int
	}
	var patterns []pattern
	for i, r := range pathRules {
		patterns = append(patterns, pattern{r.ID, r.re, pathIndex, i})
	}
	for i, g := range Groups {
		if g.re != nil {
			patterns = append(patterns, pattern{g.ID, g.re, pathIndex, len(pathRules) + i})
		}
	}
	for i, r := range queryRules {
		patterns = append(patterns, pattern{r.ID, r.re, queryIndex, i})
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		// Parts of two addresses give new ones that match other branches.
		a, b := lower(urlCases[random.IntN(len(urlCases))].url), lower(urlCases[random.IntN(len(urlCases))].url)
		text := a[:random.IntN(len(a)+1)] + b[random.IntN(len(b)+1):]
		for _, p := range patterns {
			if p.re.MatchString(text) && !p.find.possible(text).has(p.at) {
				t.Errorf("%s matches %q, but the search for its texts found none", p.id, text)
			}
		}
	}
}

// The index has to find the same as a search for every text on its own.
func TestTextIndex(t *testing.T) {
	patterns := [][]string{{"abc", "b"}, {"ab"}, nil, {"cab", "abca"}, {"c"}}
	x := indexNeeds(patterns)
	random := rand.New(rand.NewPCG(3, 4))
	for range 5000 {
		b := make([]byte, random.IntN(7))
		for i := range b {
			b[i] = "abcd"[random.IntN(4)]
		}
		text, got := string(b), x.possible(string(b))
		for i, needs := range patterns {
			want := needs == nil || slices.ContainsFunc(needs, func(n string) bool { return strings.Contains(text, n) })
			if got.has(i) != want {
				t.Fatalf("pattern %d with %q in %q: %v, want %v", i, needs, text, got.has(i), want)
			}
		}
	}
}

func TestLower(t *testing.T) {
	for in, want := range map[string]string{"": "", "abc": "abc", "/A-Z/ÄÖ\xff\xfeQ": "/a-z/ÄÖ\xff\xfeq"} {
		if got := lower(in); got != want {
			t.Errorf("lower(%q) = %q, want %q", in, got, want)
		}
	}
}

func BenchmarkURLs(b *testing.B) {
	var records []model.URLRecord
	for _, c := range urlCases {
		if u, err := urlx.Parse(c.url); err == nil {
			records = append(records, model.URLRecord{URL: u, RegisteredDomain: "example.com", Provenance: []model.Provenance{{Original: c.url}}})
		}
	}
	b.ReportAllocs()
	for i := range b.N {
		r := records[i%len(records)]
		Path(r.URL, r.RegisteredDomain)
		Query(r)
		Hide(r.URL.Normalized)
	}
}
