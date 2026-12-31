package export

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/urlx"
)

// WordKinds are the kinds of wordlist.
var WordKinds = []string{"words", "paths", "params"}

const maxWord = 64

// word is a name that somebody could have chosen, unlike a hash or a number.
var (
	word   = regexp.MustCompile(`^[A-Za-z0-9_.~$@-]+$`)
	random = regexp.MustCompile(`^[0-9._-]+$|[0-9a-fA-F]{12,}|[0-9]{5,}|^[0-9a-fA-F-]{32,}$|\.[0-9a-f]{8,}\.`)
)

// Wordlist returns names that the target itself uses, the most frequent first.
func Wordlist(ctx context.Context, in *intel.Reader, kind string) ([]string, error) {
	count := map[string]int{}
	add := func(s string) {
		if len(s) <= maxWord || kind == "paths" {
			count[s]++
		}
	}
	addPath := func(p string) {
		switch kind {
		case "paths":
			if p = strings.TrimSuffix(p, "/"); p != "" && !strings.Contains(p, "{") && analyze.Hide(p) == p {
				add(p)
			}
		case "words":
			for s := range strings.SplitSeq(p, "/") {
				s = urlx.Unescape(s)
				if word.MatchString(s) && !random.MatchString(s) && analyze.Hide(s) == s && letters(s) {
					add(s)
				}
			}
		}
	}
	addParams := func(params []string) {
		if kind == "params" {
			for _, p := range params {
				if word.MatchString(p) && !random.MatchString(p) && analyze.Hide(p) == p {
					add(p)
				}
			}
		}
	}
	err := in.Each(ctx, nil, func(e *intel.Endpoint) error {
		if !e.Groups.Static() {
			addPath(e.URL.Path)
		}
		addParams(e.Params) // includes those that code names
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !in.Filter.ByURL() {
		// The rest of what code names: paths with variable parts or on servers
		// that are not known.
		routes, err := in.Store.Routes(ctx, in.Job.Seq, in.Filter.Filter)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			if !strings.Contains(r.Target, "{") {
				continue // an endpoint of the run
			}
			p := r.Target
			if u, err := urlx.Parse(p); err == nil {
				p = u.Path
			}
			addPath(p)
			addParams(r.Params)
		}
	}
	return slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(cmp.Compare(count[b], count[a]), strings.Compare(a, b))
	}), nil
}

func letters(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
}
