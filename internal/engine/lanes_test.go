package engine

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
)

// Two crawlers that open the same pages cost the target one request for each,
// and the results do not tell the difference.
func TestCrawlersOfARunSharePages(t *testing.T) {
	results := map[bool]map[string][]string{}
	for _, share := range []bool{true, false} {
		f := newFixture(t)
		f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
			if want := map[bool]int{true: 10000, false: 1000}[share]; s.RatePerSec != want {
				t.Errorf("share %v: %s may send %d requests a second, want %d", share, tool, s.RatePerSec, want)
			}
			return adapter.Result{}, emit(s.Seed + "-found")
		}
		j := f.createWith(func(p *config.Profile) {
			p.Tools, p.SharePages, p.RatePerHost, p.ProbeURLs = []string{"katana", "gospider"}, share, 1000, 0
		}, f.base+"/a-leak", f.base+"/b")
		if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
			t.Fatalf("state %s", st)
		}
		n := map[bool]int{true: 1, false: 2}[share]
		if want := map[string]int{"/a-leak": n, "/b": n}; !maps.Equal(f.hits, want) {
			t.Errorf("share %v: requests %v, want %v", share, f.hits, want)
		}
		st, err := f.store.Stats(t.Context(), j.Seq)
		if err != nil || st.Requests != int64(2*n) || st.Shared != int64(4-2*n) {
			t.Errorf("share %v: stats %+v, %v", share, st, err)
		}
		results[share] = f.urls(j.ID)
	}
	if !maps.EqualFunc(results[true], results[false], slices.Equal) {
		t.Errorf("results with shared pages %v, without %v", results[true], results[false])
	}
}

// It takes up to half a minute to find out that a host does not answer. Other
// hosts do not wait for it, even with one worker.
func TestSilentHostsHoldUpNobody(t *testing.T) {
	f := newFixture(t)
	f.engine.Workers = 1
	crawled := make(chan struct{})
	f.runner.fn = func(context.Context, string, adapter.Spec, int, func(string) error) (adapter.Result, error) {
		close(crawled)
		return adapter.Result{}, nil
	}
	j := f.mustCreate([]string{"katana"}, "a.example.test", "b.example.test", "c.example.test", f.base+"/")
	var set settings
	if err := json.Unmarshal(j.Settings, &set); err != nil {
		t.Fatal(err)
	}
	gate, policies, err := f.engine.newGate(t.Context(), j, set)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	a, err := adapter.Get("katana")
	if err != nil {
		t.Fatal(err)
	}
	x := &execution{Engine: f.engine, job: j, profile: set.Profile, gate: gate, policies: policies, tools: []adapter.Adapter{a}, probes: map[string]*probe{},
		pages: newPages()}
	for _, host := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		p := &probe{rounds: 100, err: errNoAnswer}
		p.mu.Lock() // someone is connecting to it
		x.probes[host] = p
	}
	done := make(chan error)
	go func() { done <- x.loop(t.Context()) }()
	select {
	case <-crawled:
	case <-time.After(10 * time.Second):
		t.Error("the crawler waits for the silent hosts")
	}
	for _, p := range x.probes {
		p.mu.Unlock()
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A tool that asks archives runs beside the crawlers, unless the researcher
// wants one program at a time.
func TestArchivesAreAskedDuringTheCrawl(t *testing.T) {
	for _, workers := range []int{1, 2} {
		f := newFixture(t)
		f.engine.Workers = workers
		var active, most atomic.Int32
		asked := make(chan struct{})
		f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
			n := active.Add(1)
			defer active.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			if tool == "urlfinder" {
				close(asked)
			} else if workers > 1 {
				select {
				case <-asked: // both crawlers are busy, and still it runs
				case <-time.After(5 * time.Second):
					t.Error("the crawlers held up the archives")
				}
			} else {
				time.Sleep(20 * time.Millisecond)
			}
			return adapter.Result{}, emit(f.base + "/" + tool)
		}
		j := f.mustCreate([]string{"katana", "gospider", "urlfinder"}, "example.test", f.base+"/a", f.base+"/b")
		f.run(t.Context(), j.ID)
		if m := most.Load(); m > int32(workers)+1 || workers == 1 && m != 1 {
			t.Errorf("%d workers: %d programs at the same time", workers, m)
		}
		if f.runner.runs["urlfinder example.test"] != 1 {
			t.Errorf("%d workers: runs %v", workers, f.runner.runs)
		}
	}
}
