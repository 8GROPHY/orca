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
	if got := dump(t, s, j1.Seq, Filter{JavaScript: true}); len(got) != 1 {
		t.Fatalf("js filter: %+v", got)
	}
	if got := dump(t, s, j1.Seq, Filter{Tool: "gospider"}); len(got) != 1 || len(got[0].Tools) != 3 {
		t.Fatalf("tool filter must keep full provenance: %+v", got)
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
	if err := s2.AcquireJob(ctx, j.Seq, "two", time.Minute); err != nil {
		t.Fatal(err)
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
	if _, err := db.Exec(schemaV1 + "; INSERT INTO programs(name, created_at) VALUES('old', 1); PRAGMA user_version = 1"); err != nil {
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
