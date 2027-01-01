package intel

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/config"
)

// Factor is one reason for a score.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Why    string `json:"why"`
}

// Weight is how many points a factor gives.
type Weight struct {
	Name   string
	Points int
	Help   string
}

// Weights are the built-in factors. A score is their sum, between 0 and 100.
var Weights = []Weight{
	{"lead_high", 40, "matches a pattern with high priority"},
	{"lead_medium", 22, "matches a pattern with medium priority"},
	{"lead_low", 8, "matches a pattern with low priority"},
	{"more_leads", 4, "for each further pattern, up to three"},
	{"group_admin", 14, "belongs to the group; the two best groups count"},
	{"group_payments", 10, ""},
	{"group_authentication", 8, ""},
	{"group_management", 8, ""},
	{"group_api", 8, ""},
	{"group_accounts", 6, ""},
	{"group_files", 6, ""},
	{"parameters", 5, "takes parameters"},
	{"write_method", 6, "code sends POST, PUT, PATCH or DELETE requests to it"},
	{"answered", 8, "answered with a page"},
	{"protected", 6, "answered with 401 or 403, so it exists"},
	{"only_in_code", 8, "only scripts or API descriptions name it"},
	{"archive_only", 10, "only archives and other outside sources know it, and it still answers"},
	{"new", 10, "no earlier run of the program saw it"},
	{"static", -20, "is an image, a style sheet or a font"},
	{"same_answer", -25, "gives the same answer as many other endpoints of the host"},
	{"not_found", -40, "answered with 404 or 410 only"},
}

// Scorer turns facts about an endpoint into a score.
type Scorer struct {
	weights map[string]int
	rules   []rule
}

type rule struct {
	config.ScoreRule
	re *regexp.Regexp
}

// DefaultScorer uses the built-in weights.
func DefaultScorer() *Scorer {
	s, err := NewScorer(config.Scoring{})
	if err != nil {
		panic(err) // nothing in the defaults can be wrong
	}
	return s
}

// NewScorer applies the configuration to the built-in weights.
func NewScorer(c config.Scoring) (*Scorer, error) {
	s := &Scorer{weights: map[string]int{}}
	for _, w := range Weights {
		s.weights[w.Name] = w.Points
	}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(c.Weights)) {
		if _, ok := s.weights[name]; !ok {
			errs = append(errs, fmt.Errorf("scoring: unknown weight %q (known: %s)", name, strings.Join(slices.Sorted(maps.Keys(s.weights)), ", ")))
			continue
		}
		s.weights[name] = c.Weights[name]
	}
	for i, r := range c.Rules {
		re, err := regexp.Compile("(?i)" + r.Pattern)
		switch {
		case r.Name == "" || r.Pattern == "":
			errs = append(errs, fmt.Errorf("scoring: rule %d needs a name and a pattern", i+1))
		case err != nil:
			errs = append(errs, fmt.Errorf("scoring: rule %s: %w", r.Name, err))
		default:
			s.rules = append(s.rules, rule{r, re})
		}
	}
	return s, errors.Join(errs...)
}

const (
	maxMoreLeads  = 3
	maxGroups     = 2
	maxNamedInWhy = 4
)

// score sets the score of an endpoint, with a reason for every point.
func (s *Scorer) score(e *Endpoint) {
	add := func(name, why string) {
		if p := s.weights[name]; p != 0 {
			e.Factors = append(e.Factors, Factor{Name: name, Points: p, Why: why})
		}
	}
	tag := func(name, why string) {
		e.Tags = insert(e.Tags, strings.ReplaceAll(name, "_", "-"))
		add(name, why)
	}

	s.leads(e, add)
	ids := e.Groups.IDs()
	slices.SortStableFunc(ids, func(a, b string) int { return s.weights["group_"+b] - s.weights["group_"+a] })
	for _, id := range ids[:min(len(ids), maxGroups)] {
		add("group_"+id, "belongs to the group "+groupTitle(id))
	}
	if e.Groups.Static() {
		add("static", "static file")
	}
	if len(e.Params) > 0 {
		names := e.Params
		more := ""
		if n := len(names) - maxNamedInWhy; n > 0 {
			names, more = names[:maxNamedInWhy], fmt.Sprintf(" and %d more", n)
		}
		add("parameters", "takes parameters: "+strings.Join(names, ", ")+more)
	}
	if w := writes(e.NamedMethods); len(w) > 0 {
		tag("write_method", "code sends "+strings.Join(w, ", ")+" requests to it")
	}

	switch ok := first(e.Statuses, 200, 299); {
	case e.Gone():
		tag("not_found", "answered with "+strconv.Itoa(e.Statuses[0]))
	case ok > 0 && e.SameAs > 0:
		tag("same_answer", fmt.Sprintf("gives the same answer as %d other endpoints of the host", e.SameAs-1))
	case ok > 0:
		add("answered", "answered with "+strconv.Itoa(ok))
		if e.onlyInArchives() {
			tag("archive_only", "only archives and other outside sources know it, and it still answers")
		}
	case has(e.Statuses, 401, 403):
		tag("protected", "answered with "+strconv.Itoa(first(e.Statuses, 401, 403))+", so it exists")
	}
	if e.onlyInCode() && !e.Gone() {
		tag("only_in_code", "only scripts or API descriptions name it")
	}
	if e.New {
		tag("new", "no earlier run saw it")
	}
	for _, r := range s.rules {
		if r.re.MatchString(e.text()) {
			e.Factors = append(e.Factors, Factor{Name: r.Name, Points: r.Score, Why: "matches your rule " + r.Name})
			if r.Tag != "" {
				e.Tags = insert(e.Tags, r.Tag)
			}
		}
	}

	sum := 0
	for _, f := range e.Factors {
		sum += f.Points
	}
	e.Score = min(max(sum, 0), 100)
	slices.SortStableFunc(e.Factors, func(a, b Factor) int { return b.Points - a.Points })
}

// leads counts the most important lead in full and a few others a little.
func (s *Scorer) leads(e *Endpoint, add func(name, why string)) {
	gone := e.Gone()
	var titles []string
	best := map[string]analyze.Priority{}
	for _, h := range e.Hits {
		p := h.Rule.PriorityFor(gone)
		if p == analyze.None {
			continue
		}
		if _, ok := best[h.Rule.Title]; !ok {
			titles = append(titles, h.Rule.Title)
		}
		best[h.Rule.Title] = max(best[h.Rule.Title], p)
	}
	slices.SortStableFunc(titles, func(a, b string) int { return int(best[b] - best[a]) })
	for i, t := range titles[:min(len(titles), maxMoreLeads+1)] {
		if i == 0 {
			add("lead_"+best[t].String(), t)
		} else {
			add("more_leads", t)
		}
	}
}

// text is what the researcher's own rules are applied to: the address and the
// names of the parameters.
func (e *Endpoint) text() string {
	if len(e.Params) == 0 {
		return e.Key
	}
	return e.Key + "?" + strings.Join(e.Params, "=&") + "="
}

func groupTitle(id string) string {
	for _, g := range analyze.Groups {
		if g.ID == id {
			return g.Title
		}
	}
	return id
}

func writes(methods []string) []string {
	var out []string
	for _, m := range methods {
		if m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" {
			out = append(out, m)
		}
	}
	return out
}

func first(statuses []int, from, to int) int {
	for _, s := range statuses {
		if s >= from && s <= to {
			return s
		}
	}
	return 0
}

func has(statuses []int, any ...int) bool {
	return slices.ContainsFunc(statuses, func(s int) bool { return slices.Contains(any, s) })
}

// Top keeps the endpoints with the highest scores.
type Top[T any] struct {
	Limit int
	items []ranked[T]
}

type ranked[T any] struct {
	score int
	key   string
	v     T
}

// Add offers an endpoint. Those without any points are left out.
func (t *Top[T]) Add(score int, key string, v T) {
	if score <= 0 || t.Limit <= 0 {
		return
	}
	i, _ := slices.BinarySearchFunc(t.items, ranked[T]{score: score, key: key}, func(a, b ranked[T]) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.key, b.key)
	})
	if i >= t.Limit {
		return
	}
	t.items = slices.Insert(t.items, i, ranked[T]{score, key, v})
	t.items = t.items[:min(len(t.items), t.Limit)]
}

// List returns what was kept, best first.
func (t *Top[T]) List() []T {
	out := make([]T, len(t.items))
	for i, it := range t.items {
		out[i] = it.v
	}
	return out
}
