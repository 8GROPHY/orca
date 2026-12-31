package intel

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
)

// Filter selects URLs of a run. Empty fields match everything, and a URL has to
// match all others.
type Filter struct {
	store.Filter
	Tool       string   `json:"tool,omitempty"` // found it, perhaps with others
	JavaScript bool     `json:"javascript,omitempty"`
	Params     bool     `json:"parameterized,omitempty"`
	Statuses   []string `json:"statuses,omitempty"` // such as 200, 4xx or none
	Match      string   `json:"match,omitempty"`    // regular expression for the URL

	// These are about the endpoint as a whole.
	Groups   []string `json:"groups,omitempty"`    // in one of these
	Param    string   `json:"param,omitempty"`     // takes a parameter with this name
	Tags     []string `json:"tags,omitempty"`      // has one of these
	MinScore int      `json:"min_score,omitempty"` // has at least this score
	New      bool     `json:"new,omitempty"`       // no earlier run saw it
}

// Any reports whether the filter leaves anything out.
func (f Filter) Any() bool {
	return f.Domain != "" || f.Host != "" || f.ByURL()
}

// ByURL reports whether the filter does more than choose hosts.
func (f Filter) ByURL() bool {
	return f.Tool != "" || f.JavaScript || f.Params || f.Match != "" || f.Param != "" || len(f.Statuses) > 0 ||
		len(f.Groups) > 0 || len(f.Tags) > 0 || f.MinScore > 0 || f.New
}

// Describe names each condition in words.
func (f Filter) Describe() []string {
	var out []string
	for _, part := range []struct {
		on   bool
		text string
	}{{f.Domain != "", "the domain " + f.Domain}, {f.Host != "", "the host " + f.Host}, {f.Tool != "", "URLs that " + f.Tool + " found"},
		{f.JavaScript, "JavaScript files"}, {f.Params, "URLs with parameters"}, {f.Param != "", "endpoints with the parameter " + f.Param},
		{f.Match != "", "URLs that match " + f.Match}, {len(f.Statuses) > 0, "answers with status " + strings.Join(f.Statuses, " or ")},
		{len(f.Groups) > 0, "the groups " + strings.Join(f.Groups, ", ")}, {len(f.Tags) > 0, "the tags " + strings.Join(f.Tags, ", ")},
		{f.MinScore > 0, "endpoints with a score of at least " + strconv.Itoa(f.MinScore)}, {f.New, "endpoints that no earlier run saw"}} {
		if part.on {
			out = append(out, part.text)
		}
	}
	return out
}

// Validate checks the filter before anything is read.
func (f Filter) Validate() error {
	_, err := f.compile()
	return err
}

type compiled struct {
	Filter
	re     *regexp.Regexp
	groups analyze.GroupSet
}

func (f Filter) compile() (c compiled, err error) {
	c.Filter = f
	if f.Match != "" {
		if c.re, err = regexp.Compile("(?i)" + f.Match); err != nil {
			return c, fmt.Errorf("--match: %w", err)
		}
	}
	for _, id := range f.Groups {
		g, ok := analyze.GroupByID(id)
		if !ok {
			var known []string
			for _, g := range analyze.Groups {
				known = append(known, g.ID)
			}
			return c, fmt.Errorf("unknown group %q (known: %s)", id, strings.Join(known, ", "))
		}
		c.groups |= g
	}
	for _, s := range f.Statuses {
		if !statusFilter.MatchString(s) {
			return c, fmt.Errorf("status %q: use a code such as 200, a class such as 4xx, or none", s)
		}
	}
	return c, nil
}

var statusFilter = regexp.MustCompile(`^([1-5][0-9][0-9]|[1-5]xx|none)$`)

// byEndpoint reports whether a condition depends on the whole endpoint.
func (c compiled) byEndpoint() bool {
	return c.groups != 0 || len(c.Tags) > 0 || c.MinScore > 0 || c.New || c.Param != ""
}

func (c compiled) endpoint(e *Endpoint) bool {
	return (c.groups == 0 || e.Groups&c.groups != 0) && e.Score >= c.MinScore && (!c.New || e.New) &&
		(c.Param == "" || slices.Contains(e.Params, c.Param)) &&
		(len(c.Tags) == 0 || slices.ContainsFunc(c.Tags, func(t string) bool { return slices.Contains(e.Tags, t) }))
}

func (c compiled) url(u model.URLRecord, reported bool) bool {
	if !reported {
		return !c.ByURL()
	}
	return (c.Tool == "" || slices.Contains(u.Tools, c.Tool)) && (!c.JavaScript || u.URL.IsJavaScript()) &&
		(!c.Params || len(u.URL.ParamNames()) > 0) && (c.re == nil || c.re.MatchString(u.URL.Normalized)) && c.status(u.Observed)
}

func (c compiled) status(observed []model.ObservedResponse) bool {
	if len(c.Statuses) == 0 {
		return true
	}
	for _, want := range c.Statuses {
		if want == "none" && len(observed) == 0 {
			return true
		}
		for _, o := range observed {
			if code := strconv.Itoa(o.Status); code == want || want[1:] == "xx" && code[:1] == want[:1] {
				return true
			}
		}
	}
	return false
}
