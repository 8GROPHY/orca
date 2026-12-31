package intel

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// fixture stores runs of one program. A line describes a URL:
//
//	URL tool,tool status hash
type fixture struct {
	t     *testing.T
	store *store.SQLite
	prog  model.Program
	runs  int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "orca.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.CreateProgram(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, store: s, prog: p}
}

func (f *fixture) url(raw string) urlx.URL {
	f.t.Helper()
	u, err := urlx.Parse(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) run(state model.JobState, routes []model.Route, lines ...string) model.Job {
	f.t.Helper()
	f.runs++
	at := time.UnixMilli(int64(f.runs) * 1000)
	j := model.Job{ID: fmt.Sprint("run-", f.runs), ProgramID: f.prog.ID, Program: f.prog.Name, State: state, Settings: []byte("{}"), CreatedAt: at}
	var b model.Batch
	for _, line := range lines {
		w := append(strings.Fields(line), "", "", "")
		u := f.url(w[0])
		for tool := range strings.SplitSeq(w[1], ",") {
			tool, source, _ := strings.Cut(tool, ":")
			b.Discoveries = append(b.Discoveries, model.Discovery{URL: u, Tool: tool, Source: source, Seen: at.Add(time.Millisecond)})
		}
		var status int
		if _, err := fmt.Sscan(w[2], &status); err != nil {
			continue
		}
		b.Observations = append(b.Observations, model.Observation{URL: u, Method: "GET", Status: status})
		b.Contents = append(b.Contents, model.Content{URL: u, Method: "GET", Status: status, State: model.ContentRead, Hash: w[3], Title: "T"})
	}
	if len(routes) > 0 {
		page := f.url("https://example.com/app.js")
		b.Contents = append(b.Contents, model.Content{URL: page, Method: "GET", Status: 200, Routes: routes})
	}
	if err := f.store.CreateJob(f.t.Context(), &j, nil, nil, b); err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *fixture) read(j model.Job, filter Filter, s *Scorer) map[string]*Endpoint {
	f.t.Helper()
	out := map[string]*Endpoint{}
	r := Reader{Store: f.store, Job: j, Filter: filter, Scorer: s}
	if err := r.Each(f.t.Context(), nil, func(e *Endpoint) error {
		out[strings.TrimPrefix(e.Key, "https://example.com")] = e
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func names(e *Endpoint) string {
	var out []string
	for _, f := range e.Factors {
		out = append(out, f.Name)
	}
	return strings.Join(out, " ")
}

func TestScores(t *testing.T) {
	f := newFixture(t)
	f.run(model.JobCompleted, nil, "https://example.com/admin/users?x=1 katana 200 a", "https://example.com/seen katana")
	j := f.run(model.JobCompleted, []model.Route{
		{Method: "POST", Target: "https://example.com/api/orders", Host: "example.com", Params: []string{"qty", "sku"}, Source: "javascript"},
		{Method: "GET", Target: "https://example.com/api/orders", Host: "example.com", Source: "javascript"},
	},
		"https://example.com/admin/users?x=2 katana 200 b",
		"https://example.com/api/orders orca:javascript",
		"https://example.com/old-page urlfinder 200 c",
		"https://example.com/dead urlfinder 404 d",
		"https://example.com/logo.png katana 200 e",
		"https://example.com/.git/config gospider 403 f",
		"https://example.com/named orca:certificate",
		"https://example.com/seen katana",
		"https://example.com/s1 katana 200 same", "https://example.com/s2 katana 200 same", "https://example.com/s3 katana 200 same",
		"https://example.com/s4 katana 200 same", "https://example.com/s5?a=1 katana 200 same", "https://example.com/s5?a=2 katana 200 own",
	)
	got := f.read(j, Filter{}, nil)
	for path, want := range map[string]struct {
		factors, tags string
		score         int
	}{
		"/admin/users": {"lead_medium group_admin answered group_accounts parameters", "", 22 + 14 + 8 + 6 + 5}, // known with another query
		"/api/orders":  {"group_payments new group_api only_in_code write_method parameters", "new only-in-code write-method", 10 + 10 + 8 + 8 + 6 + 5},
		"/old-page":    {"archive_only new answered", "archive-only new", 28},
		"/dead":        {"new not_found", "new not-found", 0},
		"/logo.png":    {"new answered static", "new", 0},
		"/.git/config": {"lead_high new protected group_management", "new protected", 64},
		"/named":       {"new", "new", 10},
		"/seen":        {"", "", 0},
		"/s1":          {"new same_answer", "new same-answer", 0},
		"/s5":          {"new answered parameters", "new", 23}, // one variant is different
	} {
		e := got[path]
		if e == nil {
			t.Errorf("%s is missing", path)
			continue
		}
		if n := names(e); !sameWords(n, want.factors) || strings.Join(e.Tags, " ") != want.tags || e.Score != want.score {
			t.Errorf("%s: score %d of %q, tags %q\n   want %d of %q, tags %q", path, e.Score, n, e.Tags, want.score, want.factors, want.tags)
		}
	}
	if e := got["/api/orders"]; !slices.Equal(e.NamedMethods, []string{"GET", "POST"}) || !slices.Equal(e.Params, []string{"qty", "sku"}) {
		t.Errorf("details from code: %+v", e)
	}
	if e := got["/admin/users"]; e.New || e.Variants != 1 || e.Title != "T" || e.Read[model.ContentRead] != 1 {
		t.Errorf("details: %+v", e)
	}
	for _, e := range got {
		sum := 0
		for _, f := range e.Factors {
			if f.Why == "" {
				t.Errorf("%s: %s has no reason", e.Key, f.Name)
			}
			sum += f.Points
		}
		if e.Score != min(max(sum, 0), 100) {
			t.Errorf("%s: %d is not the sum of its factors", e.Key, e.Score)
		}
	}
	// The first run has nothing to compare with.
	first, err := f.store.Job(t.Context(), "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if e := f.read(first, Filter{}, nil)["/seen"]; e.New {
		t.Error("everything is new in a first run")
	}
}

func sameWords(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

func TestOwnWeightsAndRules(t *testing.T) {
	f := newFixture(t)
	j := f.run(model.JobCompleted, nil, "https://example.com/graph?debug=1 katana 200 a", "https://example.com/x katana 200 b")
	s, err := NewScorer(config.Scoring{Weights: map[string]int{"answered": 0, "parameters": 3},
		Rules: []config.ScoreRule{{Name: "debug-param", Pattern: `[?&]DEBUG=`, Score: 90, Tag: "mine"}, {Name: "quiet", Pattern: `/x$`, Score: -5}}})
	if err != nil {
		t.Fatal(err)
	}
	got := f.read(j, Filter{}, s)
	if e := got["/graph"]; e.Score < 93 || !slices.Contains(e.Tags, "mine") || strings.Contains(names(e), "answered") {
		t.Errorf("%d %q %q", e.Score, names(e), e.Tags)
	}
	if e := got["/x"]; e.Score != 0 || names(e) != "quiet" {
		t.Errorf("%d %q", e.Score, names(e))
	}
	for _, c := range []config.Scoring{{Weights: map[string]int{"nope": 1}}, {Rules: []config.ScoreRule{{Name: "a", Pattern: "("}}}, {Rules: []config.ScoreRule{{Pattern: "a"}}}} {
		if _, err := NewScorer(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestFilters(t *testing.T) {
	f := newFixture(t)
	f.run(model.JobCompleted, nil, "https://example.com/a katana")
	j := f.run(model.JobCompleted, []model.Route{{Method: "POST", Target: "https://example.com/api/a", Host: "example.com", Params: []string{"hidden"}, Source: "javascript"}},
		"https://example.com/a katana 200 a", "https://example.com/admin/?id=1 katana,urlfinder 403 b", "https://example.com/admin/?id=2 katana 500 c",
		"https://example.com/api/a gospider", "https://example.com/app.js katana 200 d", "https://www.example.org/x urlfinder")
	for name, c := range map[string]struct {
		f    Filter
		want string
	}{
		"nothing":      {Filter{}, "/a /admin/?id=1 /admin/?id=2 /api/a /app.js https://www.example.org/x"},
		"domain":       {Filter{Filter: store.Filter{Domain: "example.org"}}, "https://www.example.org/x"},
		"tool":         {Filter{Tool: "urlfinder"}, "/admin/?id=1 https://www.example.org/x"},
		"javascript":   {Filter{JavaScript: true}, "/app.js"},
		"parameters":   {Filter{Params: true}, "/admin/?id=1 /admin/?id=2"},
		"status":       {Filter{Statuses: []string{"403"}}, "/admin/?id=1"},
		"class":        {Filter{Statuses: []string{"5xx", "200"}}, "/a /admin/?id=2 /app.js"},
		"no answer":    {Filter{Statuses: []string{"none"}}, "/api/a https://www.example.org/x"},
		"match":        {Filter{Match: `/ADMIN/.*id=2$`}, "/admin/?id=2"},
		"group":        {Filter{Groups: []string{"admin", "javascript"}}, "/admin/?id=1 /admin/?id=2 /app.js"},
		"param":        {Filter{Param: "hidden"}, "/api/a"},
		"new":          {Filter{New: true}, "/admin/?id=1 /admin/?id=2 /api/a /app.js https://www.example.org/x"},
		"tag":          {Filter{Tags: []string{"write-method"}}, "/api/a"},
		"score":        {Filter{MinScore: 30}, "/admin/?id=1 /admin/?id=2"},
		"combinations": {Filter{Tool: "katana", Groups: []string{"admin"}, Statuses: []string{"4xx"}}, "/admin/?id=1"},
	} {
		var urls, endpoints []string
		r := Reader{Store: f.store, Job: j, Filter: c.f}
		if err := r.Each(t.Context(), func(u model.URLRecord) error {
			urls = append(urls, strings.TrimPrefix(u.URL.Normalized, "https://example.com"))
			return nil
		}, func(e *Endpoint) error {
			endpoints = append(endpoints, strings.TrimPrefix(e.Key, "https://example.com"))
			return nil
		}); err != nil {
			t.Fatal(name, err)
		}
		if got := strings.Join(urls, " "); got != c.want {
			t.Errorf("%s: URLs %q, want %q", name, got, c.want)
		}
		var want []string
		for _, u := range urls {
			u, _, _ = strings.Cut(u, "?")
			if !slices.Contains(want, u) {
				want = append(want, u)
			}
		}
		if !slices.Equal(endpoints, want) {
			t.Errorf("%s: endpoints %q, want %q", name, endpoints, want)
		}
		if c.f.Any() != (name != "nothing") || len(c.f.Describe()) == 0 != (name == "nothing") {
			t.Errorf("%s: any %v, described as %q", name, c.f.Any(), c.f.Describe())
		}
	}
	for _, bad := range []Filter{{Match: "("}, {Groups: []string{"nope"}}, {Statuses: []string{"20"}}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestTop(t *testing.T) {
	top := Top[string]{Limit: 3}
	for _, s := range []string{"5 b", "0 none", "9 z", "5 a", "1 low", "5 c"} {
		var n int
		var key string
		if _, err := fmt.Sscan(s, &n, &key); err != nil {
			t.Fatal(err)
		}
		top.Add(n, key, s)
	}
	if got := strings.Join(top.List(), ", "); got != "9 z, 5 a, 5 b" {
		t.Error(got)
	}
}

// The example configuration lists the built-in weights in a comment.
func TestExampleConfiguration(t *testing.T) {
	text, err := os.ReadFile("../../configs/orca.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ = bytes.Cut(text, []byte("\n# How endpoints are scored"))
	comment := regexp.MustCompile(`(?m)^# ((scoring|notify):| +)`)
	path := filepath.Join(t.TempDir(), "orca.yaml")
	if err := os.WriteFile(path, append([]byte("# "), comment.ReplaceAll(text, []byte("$1"))...), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{}
	for _, w := range Weights {
		want[w.Name] = w.Points
	}
	if !maps.Equal(c.Scoring.Weights, want) {
		t.Errorf("weights %v, want %v", c.Scoring.Weights, want)
	}
	if _, err := NewScorer(c.Scoring); err != nil || len(c.Scoring.Rules) != 1 || c.Notify.URL != "${ORCA_WEBHOOK}" || c.Notify.MinScore != 20 {
		t.Errorf("%+v %+v %v", c.Scoring.Rules, c.Notify, err)
	}
}
