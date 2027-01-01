package store

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func parse(t *testing.T, raw string) urlx.URL {
	t.Helper()
	u, err := urlx.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func ingestAll(t *testing.T, s Store, j model.Job, batches ...model.Batch) {
	t.Helper()
	for _, b := range batches {
		if err := s.Ingest(t.Context(), j.Seq, j.ProgramID, b); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRoutes(t *testing.T) {
	s, _ := open(t)
	page := parse(t, "https://example.com/app.js")
	content := func(routes ...model.Route) model.Batch {
		return model.Batch{Contents: []model.Content{{URL: page, Method: "GET", Status: 200, Routes: routes}}}
	}
	one := model.Route{Method: "POST", Target: "https://api.example.com/users", Host: "api.example.com", Params: []string{"name", "role"}, Source: "javascript", File: "b.ts", Line: 3}
	two := one
	two.Params, two.File, two.Line = []string{"email", "name"}, "a.ts", 9
	other := model.Route{Target: "{API}/x", Source: "javascript", Line: 1}
	first, second := newJob(t, s), newJob(t, s)
	ingestAll(t, s, first, content(one, other), content(two))
	ingestAll(t, s, second, content(two), content(other), content(one), content(one))

	want := []model.Route{
		{Method: "POST", Target: one.Target, Host: one.Host, Params: []string{"email", "name", "role"}, Source: "javascript", File: "a.ts", Line: 9, Page: page.Normalized},
		{Target: "{API}/x", Params: []string{}, Source: "javascript", Line: 1, Page: page.Normalized},
	}
	for _, j := range []model.Job{first, second} {
		got, err := s.Routes(t.Context(), j.Seq, Filter{})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, %v\nwant %+v", got, err, want)
		}
	}
	for f, n := range map[Filter]int{{Host: "api.example.com"}: 1, {Host: "example.com"}: 2, {Domain: "example.com"}: 2, {Domain: "example.org"}: 0} {
		if got, err := s.Routes(t.Context(), first.Seq, f); err != nil || len(got) != n {
			t.Errorf("%+v: %d routes, %v", f, len(got), err)
		}
	}
	if st, err := s.Stats(t.Context(), first.Seq); err != nil || st.Routes != 2 {
		t.Errorf("stats: %d routes, %v", st.Routes, err)
	}
}

func TestUnopenedURLs(t *testing.T) {
	s, _ := open(t)
	j := newJob(t, s)
	accepted := []model.Target{{Original: "example.com", Kind: "host", Value: "example.com", Host: "example.com", Accepted: true}}
	if err := s.AddTasks(t.Context(), j.Seq, accepted, []model.Task{{Tool: "orca", Seed: "https://example.com/planned", URLs: []string{"https://example.com/planned"}, Purpose: model.PurposeProbe}}); err != nil {
		t.Fatal(err)
	}
	b := model.Batch{Observations: []model.Observation{{URL: parse(t, "https://example.com/opened?a=1"), Method: "GET", Status: 200}}}
	for _, raw := range []string{"https://example.com/opened?a=2", "https://example.com/new?b=1", "https://example.com/new?b=2", "https://example.com/planned",
		"https://example.com/write-only", "https://example.com/both", "https://elsewhere.example.com/x"} {
		b.Discoveries = append(b.Discoveries, disc(t, raw, "urlfinder", "", 1))
	}
	m := disc(t, "https://example.com/app.js.map", "orca", "", 1)
	m.Source = "ref"
	b.Discoveries = append(b.Discoveries, m)
	for raw, source := range map[string]string{"https://example.com/refused-post": model.SourceWrite, "https://example.com/both": model.SourceWrite} {
		m := disc(t, raw, "katana", "", 1)
		m.Source = source
		b.Discoveries = append(b.Discoveries, m)
	}
	b.Contents = []model.Content{{URL: b.Observations[0].URL, Method: "GET", Status: 200, Routes: []model.Route{
		{Method: "POST", Target: "https://example.com/write-only", Host: "example.com", Source: "javascript"},
		{Method: "POST", Target: "https://example.com/both", Host: "example.com", Source: "javascript"},
		{Method: "GET", Target: "https://example.com/both", Host: "example.com", Source: "javascript"},
	}}}
	ingestAll(t, s, j, b)
	for source, want := range map[string][]string{
		"":    {"https://example.com/app.js.map", "https://example.com/both", "https://example.com/new?b=1"},
		"ref": {"https://example.com/app.js.map"},
	} {
		if got, err := s.UnopenedURLs(t.Context(), j.Seq, source); err != nil || !slices.Equal(got, want) {
			t.Errorf("source %q: %q, %v, want %q", source, got, err, want)
		}
	}
	for purpose, want := range map[string]int{"": 0, model.PurposeProbe: 1, model.PurposeSourceMap: 0} {
		if n, err := s.CountFollowed(t.Context(), j.Seq, purpose); err != nil || n != want {
			t.Errorf("purpose %q: %d, %v, want %d", purpose, n, err, want)
		}
	}
	if tasks, err := s.Tasks(t.Context(), j.Seq); err != nil || len(tasks) != 1 || tasks[0].Purpose != model.PurposeProbe {
		t.Errorf("tasks %+v %v", tasks, err)
	}
}

func TestCommonAnswers(t *testing.T) {
	s, _ := open(t)
	j := newJob(t, s)
	var b model.Batch
	add := func(raw string, status int, hash string) {
		u := parse(t, raw)
		b.Observations = append(b.Observations, model.Observation{URL: u, Method: "GET", Status: status})
		b.Contents = append(b.Contents, model.Content{URL: u, Method: "GET", Status: status, Hash: hash, Size: 10, Title: "App"})
	}
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		add("https://app.example.com/"+p, 200, "same")
		add("https://api.example.com/"+p, 404, "missing") // says nothing new
		add("https://www.example.com/one?v="+p, 200, "variants")
	}
	add("https://app.example.com/real", 200, "own")
	ingestAll(t, s, j, b)
	got, err := s.CommonAnswers(t.Context(), j.Seq)
	if want := []model.CommonAnswer{{Host: "app.example.com", Hash: "same", Endpoints: 5}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestKnownBefore(t *testing.T) {
	s, _ := open(t)
	j := newJob(t, s)
	ingestAll(t, s, j, model.Batch{Discoveries: []model.Discovery{
		disc(t, "https://example.com/old?a=1", "katana", "", 100), disc(t, "https://example.com/older", "katana", "", 100), disc(t, "https://example.com/new", "katana", "", 300)}})
	for endpoint, want := range map[string]bool{"https://example.com/old": true, "https://example.com/older": true, "https://example.com/ol": false, "https://example.com/new": false, "https://example.com/": false} {
		if got, err := s.KnownBefore(t.Context(), j.ProgramID, endpoint, time.UnixMilli(200)); err != nil || got != want {
			t.Errorf("%s: %v %v", endpoint, got, err)
		}
	}
	if got, err := s.KnownBefore(t.Context(), j.ProgramID+1, "https://example.com/old", time.UnixMilli(200)); err != nil || got {
		t.Errorf("another program: %v %v", got, err)
	}
	if r := dump(t, s, j.Seq, Filter{}); r[0].KnownSince.UnixMilli() != 300 {
		t.Errorf("known since %v", r[0].KnownSince)
	}
}

func TestDeleteJob(t *testing.T) {
	s, _ := open(t)
	j, kept := newJob(t, s, model.Task{Tool: "katana", Seed: "https://example.com/"}), newJob(t, s)
	u := parse(t, "https://example.com/a")
	b := model.Batch{Discoveries: []model.Discovery{disc(t, u.Normalized, "katana", "", 5)}, Observations: []model.Observation{{URL: u, Method: "GET", Status: 200}},
		Contents: []model.Content{{URL: u, Method: "GET", Status: 200, Matches: []model.ContentMatch{{Rule: "r", Evidence: "e"}}, Routes: []model.Route{{Target: "/x", Source: "s"}}}},
		Rejected: []model.Rejected{{URL: "https://out.test/", Tool: "katana", Reason: "r"}},
		Assets:   []model.Asset{{Host: "www.example.com", Source: "crtsh", InScope: true}}}
	ingestAll(t, s, j, b)
	ingestAll(t, s, kept, b)
	if err := s.AcquireJob(t.Context(), j.Seq, "me", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteJob(t.Context(), j.Seq); !errors.Is(err, ErrBusy) {
		t.Fatalf("deleted a running job: %v", err)
	}
	if err := s.FinishJob(t.Context(), j.Seq, "me", model.JobCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteJob(t.Context(), j.Seq); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Job(t.Context(), j.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("job: %v", err)
	}
	for _, table := range []string{"discoveries", "observations", "content_matches", "routes", "out_of_scope", "surface", "tasks"} {
		var n int
		if err := s.r.QueryRow("SELECT count(*) FROM "+table+" WHERE job=?", j.Seq).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows left, %v", table, n, err)
		}
	}
	if len(dump(t, s, kept.Seq, Filter{})) != 1 {
		t.Error("another job lost its results")
	}
	if known, err := s.KnownBefore(t.Context(), j.ProgramID, u.Normalized, time.UnixMilli(6)); err != nil || !known {
		t.Errorf("the program forgot when it saw the URL: %v %v", known, err)
	}
	if err := s.DeleteJob(t.Context(), 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing job: %v", err)
	}
}

func TestAllScopeRevisions(t *testing.T) {
	s, _ := open(t)
	p, err := s.CreateProgram(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, rules := range [][]model.ScopeRule{{{Pattern: "a.test"}}, {{Pattern: "a.test"}, {Pattern: "x.a.test", Exclude: true}}} {
		if _, err := s.SetScope(t.Context(), p.ID, rules); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := s.ScopeRevisions(t.Context(), p.ID)
	if err != nil || len(revs) != 2 || revs[0].Revision != 1 || len(revs[0].Rules) != 1 || len(revs[1].Rules) != 2 || !revs[1].Rules[1].Exclude {
		t.Errorf("%+v %v", revs, err)
	}
}
