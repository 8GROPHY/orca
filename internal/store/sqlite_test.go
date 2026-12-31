package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func open(t *testing.T) (*SQLite, string) {
	t.Helper()
	name := "o?rca#.db" // characters that need escaping in a DSN
	if runtime.GOOS == "windows" {
		name = "o%rca#.db" // ? is not allowed in Windows file names
	}
	path := filepath.Join(t.TempDir(), "sub dir", name)
	s, err := OpenSQLite(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

var programs atomic.Int64

func newJob(t *testing.T, s Store, tasks ...model.Task) model.Job {
	t.Helper()
	p, err := s.CreateProgram(t.Context(), "p"+fmt.Sprint(programs.Add(1)))
	if err != nil {
		t.Fatal(err)
	}
	j := model.Job{ID: "run-" + p.Name, ProgramID: p.ID, State: model.JobPending, Settings: []byte("{}"), CreatedAt: time.Now()}
	if err := s.CreateJob(t.Context(), &j, nil, tasks, model.Batch{}); err != nil {
		t.Fatal(err)
	}
	return j
}

func disc(t *testing.T, raw, tool, parent string, at int64) model.Discovery {
	t.Helper()
	u, err := urlx.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return model.Discovery{URL: u, Tool: tool, Source: "s", Parent: parent, Seen: time.UnixMilli(at)}
}

func dump(t *testing.T, s Store, seq int64, f Filter) []model.URLRecord {
	t.Helper()
	var out []model.URLRecord
	if err := s.EachURL(t.Context(), seq, f, func(r model.URLRecord) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIngestIsIdempotentAndOrderIndependent(t *testing.T) {
	s, _ := open(t)
	ds := []model.Discovery{
		disc(t, "https://a.example.com/x?a=1", "katana", "https://p2/", 30),
		disc(t, "https://A.example.com:443/x?a=1", "katana", "https://p1/", 10),
		disc(t, "https://a.example.com/x?a=1", "katana", "https://p1/", 20),
		disc(t, "https://a.example.com/x?a=1", "gospider", "", 5),
		disc(t, "https://a.example.com/x?a=1", "urlfinder", "", 50),
		disc(t, "https://example.com/z.js", "katana", "", 1),
	}
	j1, j2 := newJob(t, s), newJob(t, s)
	for range 3 {
		if err := s.Ingest(t.Context(), j1.Seq, j1.ProgramID, model.Batch{Discoveries: ds}); err != nil {
			t.Fatal(err)
		}
	}
	for i := len(ds) - 1; i >= 0; i-- {
		if err := s.Ingest(t.Context(), j2.Seq, j2.ProgramID, model.Batch{Discoveries: ds[i : i+1]}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := dump(t, s, j1.Seq, Filter{}), dump(t, s, j2.Seq, Filter{})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed the result:\n%+v\n%+v", a, b)
	}
	if len(a) != 2 || !reflect.DeepEqual(a[0].Tools, []string{"gospider", "katana", "urlfinder"}) || len(a[0].Provenance) != 4 {
		t.Fatalf("unexpected records: %+v", a)
	}
	if a[0].FirstSeen.UnixMilli() != 5 || a[0].LastSeen.UnixMilli() != 50 {
		t.Fatalf("seen range %v %v", a[0].FirstSeen, a[0].LastSeen)
	}
	for f, n := range map[Filter]int{{Host: "example.com"}: 1, {Domain: "example.com"}: 2, {Host: "x.test"}: 0} {
		if got := dump(t, s, j1.Seq, f); len(got) != n {
			t.Fatalf("filter %+v: %+v", f, got)
		}
	}
	st, err := s.Stats(t.Context(), j1.Seq)
	if err != nil || st.UniqueURLs != 2 || st.MultiTool != 1 || st.URLsByTool["katana"] != 2 {
		t.Fatalf("stats %+v %v", st, err)
	}
}

func TestClaimIsExclusive(t *testing.T) {
	s, _ := open(t)
	var tasks []model.Task
	for i := range 40 {
		tasks = append(tasks, model.Task{Tool: "t", Seed: fmt.Sprint(i)})
	}
	j := newJob(t, s, append(tasks, tasks...)...) // duplicates must collapse
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				task, _, err := s.ClaimTask(context.Background(), j.Seq)
				if err != nil {
					t.Error(err)
					return
				}
				if task == nil {
					return
				}
				mu.Lock()
				seen[task.ID]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(seen) != 40 {
		t.Fatalf("claimed %d tasks", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("task %d claimed %d times", id, n)
		}
	}
}

func TestClaimTasksOfSomeTools(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	j := newJob(t, s, model.Task{Tool: "a", Seed: "1"}, model.Task{Tool: "b", Seed: "2"}, model.Task{Tool: "c", Seed: "3"})
	claim := func(tools ...string) (string, time.Duration) {
		t.Helper()
		x, wait, err := s.ClaimTask(ctx, j.Seq, tools...)
		if err != nil {
			t.Fatal(err)
		}
		if x == nil {
			return "", wait
		}
		if x.Tool == "b" { // comes back later
			x.State = model.TaskRetrying
			if err := s.FinishTask(ctx, *x, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		return x.Tool, wait
	}
	for _, c := range []struct {
		tools []string
		want  string
		wait  bool
	}{{[]string{"b", "x"}, "b", false}, {[]string{"b"}, "", true}, {[]string{"x"}, "", false}, {[]string{"c", "b"}, "c", false},
		{[]string{"c", "b"}, "", true}, {[]string{"c"}, "", false}, {nil, "a", false}, {nil, "", true}} {
		if got, wait := claim(c.tools...); got != c.want || (wait > 0) != c.wait {
			t.Errorf("tools %q: claimed %q and wait %v, want %q", c.tools, got, wait, c.want)
		}
	}
}

func TestJobLeaseAndRecoveryAcrossRestart(t *testing.T) {
	s, path := open(t)
	j := newJob(t, s, model.Task{Tool: "t", Seed: "a"}, model.Task{Tool: "t", Seed: "b"})
	ctx := t.Context()
	if err := s.AcquireJob(ctx, j.Seq, "one", 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	done, _, err := s.ClaimTask(ctx, j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	done.State = model.TaskCompleted
	if err := s.FinishTask(ctx, *done, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ClaimTask(ctx, j.Seq); err != nil {
		t.Fatal(err)
	}
	s.Close() // crash: one task is left running

	s2, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	time.Sleep(120 * time.Millisecond)
	if got, err := s2.Job(ctx, j.ID); err != nil || got.State != model.JobPaused {
		t.Errorf("a run whose process is gone is shown as %q, %v", got.State, err)
	}
	if err := s2.SetOutput(ctx, j.Seq, model.JobOutput{Dir: "/x", Layout: "tree", Formats: []string{"csv"}}); err != nil {
		t.Fatal(err)
	}
	if err := s2.AcquireJob(ctx, j.Seq, "two", time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := s2.Job(ctx, j.ID); err != nil || got.State != model.JobRunning || got.Output.Layout != "tree" || got.Output.Dir != "/x" {
		t.Errorf("%+v %v", got, err)
	}
	if err := s2.AcquireJob(ctx, j.Seq, "three", time.Minute); !errors.Is(err, ErrBusy) {
		t.Fatalf("second owner got %v", err)
	}
	if _, err := s2.RenewJob(ctx, j.Seq, "one", time.Minute); !errors.Is(err, ErrLease) {
		t.Fatalf("stale owner renewed: %v", err)
	}
	if n, err := s2.RequeueTasks(ctx, j.Seq, false); err != nil || n != 1 {
		t.Fatalf("requeued %d %v", n, err)
	}
	if _, err := s2.CancelJob(ctx, j.Seq); err != nil {
		t.Fatal(err)
	}
	if cancel, err := s2.RenewJob(ctx, j.Seq, "two", time.Minute); err != nil || !cancel {
		t.Fatalf("cancel flag %v %v", cancel, err)
	}
}

func TestScopeRevisions(t *testing.T) {
	s, _ := open(t)
	p, _ := s.CreateProgram(t.Context(), "acme")
	if _, err := s.CreateProgram(t.Context(), "acme"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate program: %v", err)
	}
	a, b := model.ScopeRule{Pattern: "a.com"}, model.ScopeRule{Pattern: "b.com", Exclude: true}
	r1, _ := s.SetScope(t.Context(), p.ID, []model.ScopeRule{a})
	r2, _ := s.SetScope(t.Context(), p.ID, []model.ScopeRule{b, a})
	r3, err := s.SetScope(t.Context(), p.ID, []model.ScopeRule{a, b, a})
	if err != nil || r1 != 1 || r2 != 2 || r3 != 2 {
		t.Fatalf("revisions %d %d %d %v", r1, r2, r3, err)
	}
	old, err := s.Scope(t.Context(), p.ID, 1)
	if err != nil || len(old.Rules) != 1 {
		t.Fatalf("old revision %+v %v", old, err)
	}
}

func TestVersion1DatabaseIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orca.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV1 + `; INSERT INTO programs(name, created_at) VALUES('old', 1);
		INSERT INTO jobs(id, program_id, scope_revision, state, profile, settings, created_at) VALUES('run-old', 1, 1, 'failed', 'p', '{}', 1);
		PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // the second open must find nothing to do
		s, err := OpenSQLite(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		var v int
		if err := s.r.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != len(migrations) {
			t.Fatalf("version %d, %v", v, err)
		}
		if _, err := s.Program(t.Context(), "old"); err != nil {
			t.Fatalf("existing data: %v", err)
		}
		if j, err := s.Job(t.Context(), "run-old"); err != nil || j.State != model.JobFailed || j.Output.Dir != "" {
			t.Fatalf("existing run: %+v %v", j, err)
		}
		s.Close()
	}
}

func TestRelativePath(t *testing.T) {
	t.Chdir(t.TempDir())
	s, err := OpenSQLite(t.Context(), filepath.Join("data", "orca.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join("data", "orca.db")); err != nil {
		t.Error(err)
	}
}

func TestContentMatches(t *testing.T) {
	s, _ := open(t)
	j := newJob(t, s)
	d := disc(t, "https://example.com/app.js", "katana", "", 1)
	hidden, err := urlx.Parse("https://api.example.com/hidden") // opened, but not reported by the tool
	if err != nil {
		t.Fatal(err)
	}
	b := model.Batch{Discoveries: []model.Discovery{d}, Observations: []model.Observation{
		{URL: d.URL, Method: "GET", Status: 200, ContentType: "text/javascript"},
		{URL: d.URL, Method: "GET", Status: 404},
		{URL: hidden, Method: "GET", Status: 200},
	}, Contents: []model.Content{
		{URL: d.URL, Method: "GET", Status: 200, State: model.ContentRead, Matches: []model.ContentMatch{{Rule: "jwt", Evidence: "eyJ…", Line: 7, Count: 1}, {Rule: "aws", Evidence: "AKIA…", Line: 3, Count: 2}}},
		{URL: hidden, Method: "GET", Status: 200, State: model.ContentPartial, Matches: []model.ContentMatch{{Rule: "jwt", Evidence: "eyJ…", Line: 1, Count: 1}}},
	}}
	again := model.Batch{Contents: []model.Content{ // a worse second look changes nothing
		{URL: d.URL, Method: "GET", Status: 200, State: model.ContentPartial, Matches: []model.ContentMatch{{Rule: "jwt", Evidence: "eyJ…", Line: 9, Count: 1}}}}}
	for _, b := range []model.Batch{b, b, again} {
		if err := s.Ingest(t.Context(), j.Seq, j.ProgramID, b); err != nil {
			t.Fatal(err)
		}
	}
	pages, err := s.ContentMatches(t.Context(), j.Seq, Filter{})
	if err != nil || len(pages) != 2 || pages[0].URL.Normalized != hidden.Normalized || pages[1].URL.Normalized != d.URL.Normalized {
		t.Fatalf("%+v %v", pages, err)
	}
	if want := []model.ContentMatch{{Rule: "aws", Evidence: "AKIA…", Line: 3, Count: 2}, {Rule: "jwt", Evidence: "eyJ…", Line: 7, Count: 1}}; !slices.Equal(pages[1].Matches, want) {
		t.Errorf("matches %+v", pages[1].Matches)
	}
	if o := pages[1].Observed; len(o) != 2 || o[0].Content != model.ContentRead || o[1].Content != model.ContentNotRead {
		t.Errorf("responses %+v", o)
	}
	if pages[0].RegisteredDomain != "example.com" || pages[0].Observed[0].Content != model.ContentPartial {
		t.Errorf("page %+v", pages[0])
	}
	if r := dump(t, s, j.Seq, Filter{}); len(r) != 1 || r[0].Observed[0].Content != model.ContentRead {
		t.Errorf("a page that no tool reported is not a result: %+v", r)
	}
	for f, want := range map[Filter]int{{Host: "api.example.com"}: 1, {Domain: "example.com"}: 2, {Domain: "example.org"}: 0} {
		if pages, err := s.ContentMatches(t.Context(), j.Seq, f); err != nil || len(pages) != want {
			t.Errorf("%+v: %d pages, %v", f, len(pages), err)
		}
	}
}
