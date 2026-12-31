package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
)

// fakeRunner fetches the seed through the scope proxy like a crawler would
// and then reports scripted findings.
type fakeRunner struct {
	mu   sync.Mutex
	runs map[string]int // tool and seed path
	fn   func(ctx context.Context, tool string, spec adapter.Spec, run int, emit func(string) error) (adapter.Result, error)
}

func (f *fakeRunner) Version(string) string { return "v0-test" }

func (f *fakeRunner) Run(ctx context.Context, tool string, spec adapter.Spec, emit func(adapter.Finding) error) (adapter.Result, error) {
	key := tool + " " + spec.Seed[strings.LastIndexByte(spec.Seed, '/')+1:]
	f.mu.Lock()
	f.runs[key]++
	n := f.runs[key]
	f.mu.Unlock()
	if spec.ProxyURL != "" && strings.Contains(spec.Seed, "://") {
		pu, err := url.Parse(spec.ProxyURL)
		if err != nil {
			return adapter.Result{}, err
		}
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
		if resp, err := c.Get(spec.Seed); err == nil {
			resp.Body.Close()
		}
	}
	var res adapter.Result
	r, err := f.fn(ctx, tool, spec, n, func(u string) error {
		res.Findings++
		return emit(adapter.Finding{URL: u, Source: "body", Parent: spec.Seed})
	})
	res.TimedOut = r.TimedOut
	return res, err
}

type fixture struct {
	t      *testing.T
	store  *store.SQLite
	engine *Engine
	runner *fakeRunner
	prog   model.Program
	base   string // http://example.test:PORT
	mu     sync.Mutex
	hits   map[string]int
	pages  map[string]string // bodies by path; the extension decides the type
}

func newFixture(t *testing.T, rules ...string) *fixture {
	t.Helper()
	f := &fixture{t: t, hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits[r.URL.Path]++
		body, ok := f.pages[r.URL.Path]
		f.mu.Unlock()
		if ok {
			w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(r.URL.Path)))
			io.WriteString(w, body)
			return
		}
		io.WriteString(w, "ok")
		if strings.HasSuffix(r.URL.Path, "-leak") {
			io.WriteString(w, "\nkey = "+leakedKey+"\n")
		}
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	f.base = "http://example.test:" + port
	if f.store, err = store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "orca.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.store.Close() })
	if f.prog, err = f.store.CreateProgram(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}
	f.setScope(append([]string{"example.test", "*.example.test", "127.0.0.1"}, rules...)...)
	f.runner = &fakeRunner{runs: map[string]int{}}
	f.engine = &Engine{Store: f.store, Runner: f.runner, Log: slog.New(slog.DiscardHandler), Workers: 2,
		Program: func(string) config.Program { return config.Program{} }, Getenv: func(string) string { return "" },
		leaseTTL: 600 * time.Millisecond, backoffBase: 10 * time.Millisecond}
	return f
}

func (f *fixture) setScope(rules ...string) {
	f.t.Helper()
	var out []model.ScopeRule
	for _, s := range rules {
		text, ex := strings.CutPrefix(s, "!")
		r, err := scope.ParseRule(text, ex)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, model.ScopeRule{Pattern: r.Pattern, Exclude: ex})
	}
	if _, err := f.store.SetScope(f.t.Context(), f.prog.ID, out); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) create(tools []string, inputs ...string) (model.Job, []model.Target, error) {
	p := config.Default().Profiles["standard"]
	p.Tools, p.ExpandHosts, p.RatePerHost, p.RateTotal, p.Retries = tools, 0, 1000, 10000, 2
	var ts []model.Target
	for _, in := range inputs {
		ts = append(ts, target.Parse(in))
	}
	return f.engine.Create(f.t.Context(), Request{Program: f.prog, ProfileName: "test", Profile: p,
		Resolve: map[string]string{"example.test": "127.0.0.1"}, Targets: ts})
}

func (f *fixture) mustCreate(tools []string, inputs ...string) model.Job {
	f.t.Helper()
	j, _, err := f.create(tools, inputs...)
	if err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *fixture) run(ctx context.Context, id string) model.JobState {
	f.t.Helper()
	j, err := f.store.Job(f.t.Context(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	st, err := f.engine.Run(ctx, j)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	if j, err = f.store.Job(f.t.Context(), id); err != nil || j.State != st {
		f.t.Fatalf("stored state %s, returned %s, %v", j.State, st, err)
	}
	return st
}

func (f *fixture) urls(id string) map[string][]string {
	f.t.Helper()
	j, err := f.store.Job(f.t.Context(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string][]string{}
	if err := f.store.EachURL(f.t.Context(), j.Seq, store.Filter{}, func(r model.URLRecord) error {
		out[strings.TrimPrefix(r.URL.Normalized, f.base)] = r.Tools
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func TestRetriedTaskCreatesNoDuplicates(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, n int, emit func(string) error) (adapter.Result, error) {
		for i := range 600 { // more than one batch
			if err := emit(fmt.Sprintf("%s/p%d", f.base, i)); err != nil {
				return adapter.Result{}, err
			}
		}
		if n < 3 {
			return adapter.Result{}, errors.New("crashed")
		}
		return adapter.Result{}, nil
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	if n := f.runner.runs["katana "]; n != 3 {
		t.Errorf("%d attempts", n)
	}
	st, err := f.store.Stats(t.Context(), j.Seq)
	if err != nil || st.UniqueURLs != 601 || st.Discoveries != 601 || st.Retries != 2 {
		t.Errorf("stats %+v %v", st, err)
	}
}

func TestExhaustedRetriesAndUnreachableTargets(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		if tool == "gospider" {
			return adapter.Result{}, errors.New("boom")
		}
		return adapter.Result{}, nil
	}
	j := f.mustCreate([]string{"katana", "gospider"}, f.base+"/")
	if st := f.run(t.Context(), j.ID); st != model.JobPartial {
		t.Errorf("state %s", st)
	}
	dead := f.mustCreate([]string{"katana"}, "http://example.test:1/")
	if st := f.run(t.Context(), dead.ID); st != model.JobFailed {
		t.Errorf("unreachable target ended as %s", st)
	}
}

func TestDeadHosts(t *testing.T) {
	f := newFixture(t)
	// Connecting to the broadcast address fails at once on every system.
	f.setScope("example.test", "*.example.test", "127.0.0.1", "255.255.255.255")
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		return adapter.Result{}, emit(s.Seed + "found")
	}
	create := func(inputs ...string) model.Job {
		t.Helper()
		p := config.Default().Profiles["standard"]
		p.Tools, p.RatePerHost, p.RateTotal, p.Retries = []string{"katana", "gospider"}, 1000, 10000, 2
		var ts []model.Target
		for _, in := range inputs {
			ts = append(ts, target.Parse(in))
		}
		j, _, err := f.engine.Create(t.Context(), Request{Program: f.prog, ProfileName: "test", Profile: p, Targets: ts,
			Resolve: map[string]string{"example.test": "127.0.0.1", "dead.example.test": "255.255.255.255", "inside.example.test": "10.0.0.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	status := func(j model.Job) map[string]string {
		t.Helper()
		hosts, err := export.Hosts(t.Context(), f.store, j)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, h := range hosts {
			out[h.Host] = h.Status
		}
		return out
	}

	j := create(f.base+"/", "inside.example.test", "dead.example.test")
	if got := status(j); got["example.test"] != export.HostUnfinished {
		t.Errorf("before the run: %v", got)
	}
	if st := f.run(t.Context(), j.ID); st != model.JobPartial {
		t.Errorf("state %s", st)
	}
	want := map[string]string{"example.test": export.HostCrawled, "dead.example.test": export.HostNoAnswer, "inside.example.test": export.HostNoAddress}
	if got := status(j); !maps.Equal(got, want) {
		t.Errorf("hosts %v, want %v", got, want)
	}
	tasks, err := f.store.Tasks(t.Context(), j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]int64{}
	for _, x := range tasks {
		if x.Host() == "inside.example.test" && x.Attempts != 1 {
			t.Errorf("%s retried a host without an address", x.Tool)
		}
		if x.Host() != "example.test" {
			probes[x.Host()] += int64(x.Attempts) // both tools keep their own count of attempts
		}
	}
	if probes["dead.example.test"] != 6 || probes["inside.example.test"] != 2 {
		t.Errorf("attempts %v", probes)
	}
	if n, err := f.store.RequeueTasks(t.Context(), j.Seq, true); err != nil || n != 4 {
		t.Errorf("resuming retries %d tasks, want 4 (%v)", n, err)
	}

	// A name that leads nowhere is not a failure of the run.
	j = create(f.base+"/", "inside.example.test")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Errorf("state %s", st)
	}
}

func TestProbesAreSharedBetweenTools(t *testing.T) {
	f := newFixture(t)
	f.setScope("dead.example.test", "255.255.255.255")
	set := settings{Profile: config.Default().Profiles["standard"], Resolve: map[string]string{"dead.example.test": "255.255.255.255"}}
	gate, _, err := f.engine.newGate(t.Context(), model.Job{ProgramID: f.prog.ID}, set)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	x := &execution{Engine: f.engine, gate: gate, probes: map[string]*probe{}}
	s := &sink{x: x, blocked: map[string]int{}}
	for _, c := range []struct{ attempt, requests int }{{1, 2}, {1, 2}, {2, 4}, {2, 4}, {3, 6}, {1, 6}} { // https and http per round
		if _, err := x.probe(t.Context(), "dead.example.test", c.attempt, s); !errors.Is(err, errNoAnswer) {
			t.Fatalf("err %v", err)
		}
		if s.requests != int64(c.requests) {
			t.Errorf("attempt %d: %d requests, want %d", c.attempt, s.requests, c.requests)
		}
	}
}

func TestToolsWorkOnDifferentHosts(t *testing.T) {
	f := newFixture(t)
	j := f.mustCreate([]string{"katana", "gospider"}, "b.example.test", "a.example.test")
	var got []string
	for range 4 {
		x, _, err := f.store.ClaimTask(t.Context(), j.Seq)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, x.Tool+" "+x.Seed)
	}
	if want := []string{"katana a.example.test", "katana b.example.test", "gospider a.example.test", "gospider b.example.test"}; !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// Progress writes lines to the terminal, so two tasks that end together must
// not call it at the same time.
func TestProgressIsCalledOneAtATime(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		return adapter.Result{}, emit(s.Seed)
	}
	var busy sync.Mutex
	var calls atomic.Int32
	f.engine.Progress = func(model.Task) {
		calls.Add(1)
		if !busy.TryLock() {
			t.Error("called again before the last call returned")
			return
		}
		time.Sleep(200 * time.Millisecond) // long enough for the other worker to finish a task
		busy.Unlock()
	}
	j := f.mustCreate([]string{"katana", "gospider"}, f.base+"/a", f.base+"/b")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted || calls.Load() != 4 {
		t.Errorf("state %s after %d calls", st, calls.Load())
	}
}

func TestInterruptAndResumeSkipsCompletedWork(t *testing.T) {
	f := newFixture(t)
	f.engine.Workers = 1
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	f.runner.fn = func(ctx context.Context, _ string, s adapter.Spec, n int, emit func(string) error) (adapter.Result, error) {
		if err := emit(s.Seed + "-found"); err != nil {
			return adapter.Result{}, err
		}
		if strings.HasSuffix(s.Seed, "/b") && n == 1 {
			interrupt()
			<-ctx.Done()
			return adapter.Result{}, ctx.Err()
		}
		return adapter.Result{}, nil
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/a", f.base+"/b", f.base+"/c")
	if st := f.run(ctx, j.ID); st != model.JobPaused {
		t.Fatalf("state %s", st)
	}
	if _, ok := f.urls(j.ID)["/b-found"]; !ok {
		t.Error("results of the interrupted task were lost")
	}
	requests := func() int64 {
		t.Helper()
		st, err := f.store.Stats(t.Context(), j.Seq)
		if err != nil {
			t.Fatal(err)
		}
		return st.Requests
	}
	if n := requests(); n != 2 { // a and b
		t.Errorf("%d requests recorded before resuming, want 2", n)
	}
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state after resume %s", st)
	}
	if r := f.runner.runs; r["katana a"] != 1 || r["katana b"] != 2 || r["katana c"] != 1 {
		t.Errorf("runs %v", r)
	}
	if n := requests(); n != 4 { // b twice
		t.Errorf("%d requests recorded, want 4", n)
	}
	job, _ := f.store.Job(t.Context(), j.ID)
	if _, err := f.engine.Run(t.Context(), job); !errors.Is(err, ErrFinished) {
		t.Errorf("completed job ran again: %v", err)
	}
}

// Resuming a run must not give it a new request budget.
func TestBudgetCoversTheWholeRun(t *testing.T) {
	f := newFixture(t)
	f.engine.Workers = 1
	f.engine.Program = func(string) config.Program { return config.Program{MaxRequestsPerHost: 2} }
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, n int, emit func(string) error) (adapter.Result, error) {
		if strings.HasSuffix(s.Seed, "/b") && n == 1 {
			interrupt()
		}
		return adapter.Result{}, emit(s.Seed)
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/a", f.base+"/b", f.base+"/c")
	if st := f.run(ctx, j.ID); st != model.JobPaused {
		t.Fatalf("state %s", st)
	}
	f.run(t.Context(), j.ID)
	if want := map[string]int{"/a": 1, "/b": 1}; !maps.Equal(f.hits, want) {
		t.Errorf("requests %v, want %v", f.hits, want)
	}
	if st, err := f.store.Stats(t.Context(), j.Seq); err != nil || st.Requests != 2 || st.BudgetHit != 2 || st.Blocked["host_budget"] != 2 {
		t.Errorf("stats %+v %v", st, err)
	}
}

// A crawler's request that could change data is not sent, unless the program's
// configuration allows it. Its address is kept, but --probe leaves it alone.
func TestWritesNeedPermission(t *testing.T) {
	for allow, hits := range map[bool]map[string]int{false: {"/a": 1}, true: {"/a": 1, "/account/close": 1}} {
		f := newFixture(t)
		f.engine.Program = func(name string) config.Program { return config.Program{AllowWriteMethods: allow && name == "acme"} }
		f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
			pu, _ := url.Parse(s.ProxyURL)
			c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
			if resp, err := c.Post(f.base+"/account/close", "text/plain", nil); err == nil {
				resp.Body.Close()
			}
			return adapter.Result{}, emit(s.Seed)
		}
		j := f.mustCreate([]string{"katana"}, f.base+"/a")
		if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
			t.Fatalf("state %s", st)
		}
		if !maps.Equal(f.hits, hits) {
			t.Errorf("writes allowed %v: requests %v, want %v", allow, f.hits, hits)
		}
		if allow {
			continue
		}
		if st, err := f.store.Stats(t.Context(), j.Seq); err != nil || st.Blocked["write_method"] != 1 {
			t.Errorf("stats %+v %v", st, err)
		}
		if got := f.urls(j.ID)["/account/close"]; !slices.Equal(got, []string{"katana"}) {
			t.Errorf("the refused address was found by %q", got)
		}
		if got, err := f.store.UnopenedURLs(t.Context(), j.Seq, ""); err != nil || len(got) != 0 {
			t.Errorf("would be probed: %q %v", got, err)
		}
	}
}

// leakedKey has the format of an AWS key ID. It is made up.
const leakedKey = "AKIA" + "Q3EGR7XTKB5WZAM2"

// ORCA reads the pages that crawlers open, also after a run was resumed, sends
// no requests of its own for that, and never keeps a credential.
func TestContentIsRead(t *testing.T) {
	f := newFixture(t)
	f.engine.Workers = 1
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		if strings.HasSuffix(s.Seed, "/b") {
			interrupt() // between the two pages with a match
		}
		return adapter.Result{}, emit(s.Seed)
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/a-leak", f.base+"/b", f.base+"/c-leak")
	if st := f.run(ctx, j.ID); st != model.JobPaused {
		t.Fatalf("state %s", st)
	}
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	pages, err := f.store.ContentMatches(t.Context(), j.Seq, store.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pages {
		got = append(got, p.URL.Path)
		if len(p.Matches) != 1 || p.Matches[0].Rule != "cloud-credential" || p.Matches[0].Line != 2 || strings.Contains(p.Matches[0].Evidence, leakedKey) {
			t.Errorf("%s: %+v", p.URL.Path, p.Matches)
		}
	}
	if want := []string{"/a-leak", "/c-leak"}; !slices.Equal(got, want) {
		t.Errorf("pages with a match %q, want %q", got, want)
	}
	if f.hits["/a-leak"] != 1 || f.hits["/c-leak"] != 1 {
		t.Errorf("reading pages changed the requests: %v", f.hits)
	}
}

func TestCrashRecovery(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		return adapter.Result{}, emit(s.Seed + "-found")
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/a", f.base+"/b")
	// A process that died while holding the job and one task.
	if err := f.store.AcquireJob(t.Context(), j.Seq, "dead", 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.ClaimTask(t.Context(), j.Seq); err != nil {
		t.Fatal(err)
	}
	job, _ := f.store.Job(t.Context(), j.ID)
	if _, err := f.engine.Run(t.Context(), job); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("took over a live job: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	if got := f.urls(j.ID); got["/a-found"] == nil || got["/b-found"] == nil {
		t.Errorf("urls %v", got)
	}
}

func TestCancelFromAnotherProcess(t *testing.T) {
	f := newFixture(t)
	started := make(chan struct{})
	f.runner.fn = func(ctx context.Context, _ string, _ adapter.Spec, _ int, _ func(string) error) (adapter.Result, error) {
		close(started)
		<-ctx.Done()
		return adapter.Result{}, ctx.Err()
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/")
	go func() {
		<-started
		if _, err := f.store.CancelJob(context.Background(), j.Seq); err != nil {
			t.Error(err)
		}
	}()
	if st := f.run(t.Context(), j.ID); st != model.JobCancelled {
		t.Fatalf("state %s", st)
	}
	tasks, _ := f.store.Tasks(t.Context(), j.Seq)
	if tasks[0].State != model.TaskCancelled {
		t.Errorf("task %s", tasks[0].State)
	}
}

func TestNarrowedScopeAppliesToResumedJobs(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		return adapter.Result{}, errors.Join(emit(f.base+"/secret/x"), emit(f.base+"/fine"))
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/ok", f.base+"/secret")
	f.setScope("example.test", "127.0.0.1", "!"+f.base+"/secret")
	if st := f.run(t.Context(), j.ID); st != model.JobPartial {
		t.Fatalf("state %s", st)
	}
	if f.hits["/secret"] != 0 || f.runner.runs["katana secret"] != 0 {
		t.Error("a target removed from scope was contacted")
	}
	got := f.urls(j.ID)
	if got["/secret/x"] != nil || got["/fine"] == nil {
		t.Errorf("urls %v", got)
	}
}

func TestTimeouts(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, tool string, _ adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		if tool == "katana" {
			return adapter.Result{TimedOut: true}, emit(f.base + "/partial")
		}
		return adapter.Result{TimedOut: true}, nil
	}
	j := f.mustCreate([]string{"katana"}, f.base+"/")
	if st := f.run(t.Context(), j.ID); st != model.JobPartial {
		t.Errorf("timeout with results: %s", st)
	}
	j = f.mustCreate([]string{"gospider"}, f.base+"/")
	if st := f.run(t.Context(), j.ID); st != model.JobFailed {
		t.Errorf("timeout without results: %s", st)
	}
}

func TestCreateAppliesScopeAndCapsSeeds(t *testing.T) {
	f := newFixture(t, "!http://example.test/no")
	if _, ts, err := f.create([]string{"katana"}, "https://evil.test/", "evil.test", "bad host", "https://example.test/no/x"); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("err %v targets %+v", err, ts)
	}
	var in []string
	for i := range 50 {
		in = append(in, fmt.Sprintf("https://example.test/p%02d", i))
	}
	j := f.mustCreate([]string{"katana", "gospider", "urlfinder"}, append(in, "EXAMPLE.test", "example.test", "sub.example.test")...)
	tasks, err := f.store.Tasks(t.Context(), j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, x := range tasks {
		n[x.Tool]++
	}
	if n["katana"] != maxSeedsPerOrigin+2 || n["gospider"] != maxSeedsPerOrigin+2 || n["urlfinder"] != 2 {
		t.Errorf("tasks %v", n)
	}
	if got := f.urls(j.ID); len(got) != 50 {
		t.Errorf("%d imported URLs recorded", len(got))
	}
}

var volatileRE = regexp.MustCompile(`"(first_seen|last_seen)":"[^"]*"`)

// snapshot maps export paths to contents without timestamps and run IDs.
func snapshot(t *testing.T, dir, run string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || slices.Contains([]string{"manifest.json", "summary.json", "summary.txt"}, d.Name()) {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[rel] = strings.ReplaceAll(volatileRE.ReplaceAllString(string(b), `"$1":""`), run, "RUN")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestResultsDoNotDependOnWorkersOrLayout(t *testing.T) {
	f := newFixture(t)
	f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		offset := map[string]int{"katana": 0, "gospider": 100}[tool]
		for i := range 300 {
			u := fmt.Sprintf("https://h%d.example.test/d%d/x.js?id=%d&token=s%d", i%4, i%7, (i+offset)%200, i)
			if i%3 == 0 {
				u = fmt.Sprintf("%s/a%d", f.base, (i*7+offset)%150)
			}
			if err := emit(u); err != nil {
				return adapter.Result{}, err
			}
		}
		return adapter.Result{}, nil
	}
	var want map[string]string
	for _, workers := range []int{1, 8, 3} {
		f.engine.Workers = workers
		j := f.mustCreate([]string{"katana", "gospider"}, f.base+"/s1", f.base+"/s2", f.base+"/s3")
		if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
			t.Fatal(st)
		}
		job, err := f.store.Job(t.Context(), j.ID)
		if err != nil {
			t.Fatal(err)
		}
		write := func(layout string) map[string]string {
			o := export.Options{Dir: t.TempDir(), Layout: layout, ByTool: true, Formats: export.Formats}
			dir, err := export.Write(t.Context(), f.store, job, o)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
			o.Dir = t.TempDir()
			again, err := export.Write(t.Context(), f.store, job, o)
			if err != nil {
				t.Fatal(err)
			}
			// The manifest holds a checksum of every file, so equal manifests
			// mean byte-identical exports.
			if raw2, _ := os.ReadFile(filepath.Join(again, "manifest.json")); string(raw) != string(raw2) || !json.Valid(raw) {
				t.Errorf("%s export is not reproducible", layout)
			}
			return snapshot(t, dir, j.ID)
		}
		tree, flat := write("tree"), write("flat")
		if want == nil {
			want = tree
		}
		if len(tree) != len(want) {
			t.Errorf("workers=%d wrote %d files, want %d", workers, len(tree), len(want))
		}
		for p, c := range want {
			if strings.HasSuffix(p, ".csv") {
				continue // carries timestamps, in other positions
			}
			if tree[p] != c {
				t.Errorf("workers=%d changed %s", workers, p)
			}
		}
		for p, c := range flat {
			tp := filepath.Join("_all", p)
			if strings.HasPrefix(p, "out-of-scope.") || strings.HasPrefix(p, "hosts.") || p == ".orca-run" {
				tp = p // describes the run, not a level
			}
			if tree[tp] != c {
				t.Errorf("flat %s differs from tree %s", p, tp)
			}
		}
	}
}

// crossHost scripts a site where example.test links to api.example.test.
func crossHost(t *testing.T, follow int) (*fixture, model.Job, func() [][]string) {
	f := newFixture(t, "!http://api.example.test/private")
	api := strings.Replace(f.base, "example.test", "api.example.test", 1)
	f.setScope("example.test", "*.example.test", "127.0.0.1", "!"+api+"/private")
	var mu sync.Mutex
	var followed [][]string
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		links := []string{}
		switch {
		case len(s.URLs) > 0:
			mu.Lock()
			var paths []string
			for _, u := range s.URLs {
				paths = append(paths, strings.TrimPrefix(u, api))
			}
			followed = append(followed, paths)
			mu.Unlock()
			links = append(links, api+"/same-host")
		case strings.HasPrefix(s.Seed, f.base):
			links = append(links, api+"/a", api+"/b?id=1", api+"/logo.png", api+"/private/x", api+"/", "https://out.test/x", f.base+"/own")
		}
		for _, l := range links {
			if err := emit(l); err != nil {
				return adapter.Result{}, err
			}
		}
		return adapter.Result{}, nil
	}
	p := config.Default().Profiles["standard"]
	p.Tools, p.ExpandHosts, p.FollowURLs, p.RatePerHost, p.RateTotal, p.Retries = []string{"katana"}, 0, follow, 1000, 10000, 0
	j, _, err := f.engine.Create(t.Context(), Request{Program: f.prog, ProfileName: "test", Profile: p,
		Resolve: map[string]string{"example.test": "127.0.0.1", "api.example.test": "127.0.0.1"},
		Targets: []model.Target{target.Parse(f.base + "/"), target.Parse(api + "/")}})
	if err != nil {
		t.Fatal(err)
	}
	return f, j, func() [][]string { mu.Lock(); defer mu.Unlock(); return followed }
}

func TestLinksBetweenHostsAreOpened(t *testing.T) {
	for _, c := range []struct {
		limit int
		want  [][]string
	}{{10, [][]string{{"/a", "/b?id=1"}}}, {1, [][]string{{"/a"}}}, {0, nil}} {
		f, j, followed := crossHost(t, c.limit)
		if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
			t.Fatalf("state %s", st)
		}
		// Not followed: seeds, static files, excluded paths, other domains, same-host links.
		if got := followed(); !slices.EqualFunc(got, c.want, slices.Equal[[]string]) {
			t.Errorf("limit %d: followed %q, want %q", c.limit, got, c.want)
		}
		if f.hits["/private/x"] != 0 {
			t.Error("an excluded path was requested")
		}
	}
}
