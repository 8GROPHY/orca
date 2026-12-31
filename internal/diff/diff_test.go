package diff

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/mine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// history is a program with runs that a test describes one by one.
type history struct {
	t *testing.T
	s *store.SQLite
	p model.Program
	n int
}

func newHistory(t *testing.T) *history {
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
	return &history{t: t, s: s, p: p}
}

// run stores a run. Each page is an address, optionally with a status and the
// name of its content.
func (h *history) run(state model.JobState, routes []model.Route, pages ...string) model.Job {
	h.t.Helper()
	h.n++
	at := time.UnixMilli(int64(h.n) * 1_000_000)
	j := model.Job{ID: fmt.Sprintf("run-%d", h.n), ProgramID: h.p.ID, State: state, Profile: "quick", Settings: []byte("{}"), CreatedAt: at}
	var b model.Batch
	var last urlx.URL
	for _, page := range pages {
		f := strings.Fields(page)
		u, err := urlx.Parse(f[0])
		if err != nil {
			h.t.Fatal(err)
		}
		last = u
		b.Discoveries = append(b.Discoveries, model.Discovery{URL: u, Tool: "katana", Source: "body", Seen: at.Add(time.Second)})
		if len(f) > 1 {
			var status int
			if _, err := fmt.Sscan(f[1], &status); err != nil {
				h.t.Fatal(err)
			}
			c := model.Content{URL: u, Method: "GET", Status: status, State: model.ContentRead}
			if len(f) > 2 {
				c.Hash = f[2]
			}
			b.Observations = append(b.Observations, model.Observation{URL: u, Method: "GET", Status: status})
			b.Contents = append(b.Contents, c)
		}
	}
	if routes != nil {
		b.Contents = append(b.Contents, model.Content{URL: last, Method: "GET", Status: 200, State: model.ContentRead, Routes: routes})
	}
	if err := h.s.CreateJob(h.t.Context(), &j, []model.Target{{Original: "a.test", Kind: target.KindHost, Value: "a.test", Host: "a.test", Accepted: true}}, nil, b); err != nil {
		h.t.Fatal(err)
	}
	j, err := h.s.Job(h.t.Context(), j.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return j
}

func (h *history) compare(a, b model.Job, o Options) *Result {
	h.t.Helper()
	r, err := Compare(h.t.Context(), h.s, a, b, o)
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

func TestCompare(t *testing.T) {
	h := newHistory(t)
	first := h.run(model.JobCompleted, nil, "https://a.test/once 200")
	a := h.run(model.JobCompleted, []model.Route{{Method: "GET", Target: "{API}/old", Source: mine.FromScript}},
		"https://a.test/", "https://a.test/admin 403", "https://a.test/item?id=1 200", "https://a.test/item?id=2 404", "https://a.test/old-page 200",
		"https://a.test/same 200 aaaa", "https://b.test/x", "https://a.test/app.js 200 1111")
	b := h.run(model.JobPartial, []model.Route{
		{Method: "GET", Target: "{API}/old", Source: mine.FromScript},
		{Method: "DELETE", Target: "{API}/users/{id}", Params: []string{"force"}, Source: mine.FromScript},
		{Method: "POST", Target: "https://a.test/same", Host: "a.test", Source: mine.FromScript},
		{Method: "GET", Target: "https://other.test/v1", Host: "other.test", Source: mine.FromScript},
	},
		"https://a.test/", "https://a.test/admin 200", "https://a.test/item?id=3&sort=up 200", "https://a.test/once", "https://a.test/backup.sql",
		"https://a.test/same 200 bbbb", "https://api.a.test/v1", "https://b.test/x", "https://a.test/app.js 200 2222")

	r := h.compare(a, b, Options{})
	var fresh []string
	for _, e := range r.New {
		fresh = append(fresh, fmt.Sprintf("%s %t", e.Endpoint.Endpoint, e.Never))
	}
	if want := []string{"https://a.test/backup.sql true", "https://api.a.test/v1 true", "https://a.test/once false"}; !slices.Equal(fresh, want) {
		t.Errorf("new endpoints %q", fresh)
	}
	var changed []string
	for _, c := range r.Changed {
		changed = append(changed, c.Endpoint+": "+strings.Join(c.What(), "; "))
	}
	slices.Sort(changed)
	if want := []string{
		"https://a.test/admin: answered 403, now 200",
		"https://a.test/app.js: the script has other content",
		"https://a.test/item: new parameters: sort",
		"https://a.test/same: code now sends POST",
	}; !slices.Equal(changed, want) {
		t.Errorf("changed endpoints\n%s", strings.Join(changed, "\n"))
	}
	for part, want := range map[string]string{
		"hosts": "api.a.test", "code": "https://other.test/v1 {API}/users/{id}", "missing": "https://a.test/old-page", "scripts": "https://a.test/app.js",
	} {
		if got := strings.Join(r.List(part), " "); got != want {
			t.Errorf("%s: %s, want %s", part, got, want)
		}
	}
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "run-3 is partial") {
		t.Errorf("notes %q", r.Notes)
	}
	want := Totals{Hosts: 1, New: 3, Never: 2, Changed: 4, Scripts: 1, Routes: 2, Missing: 1}
	if r.Totals != want {
		t.Errorf("totals %+v", r.Totals)
	}
	if got := "1 new or changed host, 3 new endpoints (2 never seen before), 4 changed endpoints, 2 addresses new in code, 1 endpoint not found again"; r.Summary() != got {
		t.Errorf("summary %q", r.Summary())
	}

	// Limits shorten the lists and not the totals.
	if r := h.compare(a, b, Options{Limit: 1}); r.Totals != want || len(r.New) != 1 || len(r.Changed) != 1 || len(r.Routes) != 1 {
		t.Errorf("limited to %d, %d and %d of %+v", len(r.New), len(r.Changed), len(r.Routes), r.Totals)
	}
	if r := h.compare(a, b, Options{Filter: store.Filter{Host: "api.a.test"}}); r.Totals.New != 1 || r.Totals.Changed+r.Totals.Missing > 0 {
		t.Errorf("one host: %+v", r.Totals)
	}
	if r := h.compare(b, b, Options{}); r.Totals != (Totals{}) || r.Totals.Any() || r.Summary() != "No difference" {
		t.Errorf("a run differs from itself: %+v", r.Totals)
	}
	var text strings.Builder
	if err := r.Text(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"run-3 compared with run-2", "(an earlier run saw it)", "DELETE {API}/users/{id} with force", "api.a.test  new\n"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("no %q in\n%s", want, text.String())
		}
	}

	if x, y, err := Pick(t.Context(), h.s, "", "", ""); err != nil || x.Seq != a.Seq || y.Seq != b.Seq {
		t.Errorf("picked %s and %s, %v", x.ID, y.ID, err)
	}
	if x, y, err := Pick(t.Context(), h.s, "", first.ID, ""); err != nil || x.Seq != first.Seq || y.Seq != b.Seq {
		t.Errorf("picked %s and %s, %v", x.ID, y.ID, err)
	}
	if _, _, err := Pick(t.Context(), h.s, "", "", first.ID); err == nil || !strings.Contains(err.Error(), "nothing to compare") {
		t.Errorf("the first run has nothing before it: %v", err)
	}
	if _, _, err := Pick(t.Context(), h.s, "", a.ID, a.ID); err == nil {
		t.Error("a run was compared with itself")
	}
}
