package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/source"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
)

func TestDomains(t *testing.T) {
	for hosts, want := range map[string]string{
		"example.com":                            "example.com",
		"a.example.com b.example.com":            "example.com",
		"a.b.example.com c.b.example.com":        "b.example.com",
		"b.example.com a.b.example.com":          "b.example.com",
		"ab.example.com b.example.com":           "example.com",
		"www.example.co.uk shop.example.co.uk":   "example.co.uk",
		"a.example.com b.example.org z.test.org": "a.example.com b.example.org z.test.org",
	} {
		if got := strings.Join(domains(strings.Fields(hosts)), " "); got != want {
			t.Errorf("domains(%s) = %s, want %s", hosts, got, want)
		}
	}
	if got := domains(nil); len(got) != 0 {
		t.Errorf("domains() = %q", got)
	}
}

// both asks real sources and only pretends to crawl.
type both struct {
	ToolRunner
	*fakeRunner
}

func (b both) Version(tool string) string { return b.fakeRunner.Version(tool) }

func (b both) Run(ctx context.Context, tool string, spec adapter.Spec, emit func(adapter.Finding) error) (adapter.Result, error) {
	if tool == adapter.OSINT {
		return b.ToolRunner.Run(ctx, tool, spec, emit)
	}
	return b.fakeRunner.Run(ctx, tool, spec, emit)
}

// library is an external source that gives the same answer to every question.
type library struct {
	mu     sync.Mutex
	asked  []string
	answer string
	status int
}

func (l *library) questions() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Sorted(slices.Values(l.asked))
}

func (f *fixture) library(answer string) *library {
	f.t.Helper()
	l := &library{answer: answer, status: 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.asked = append(l.asked, r.URL.Query().Get("q"))
		w.WriteHeader(l.status)
		io.WriteString(w, l.answer)
	}))
	f.t.Cleanup(srv.Close)
	r, err := source.New(source.Config{Agent: "orca/test", Getenv: func(string) string { return "" },
		Custom: []source.CustomSource{{Name: "library", URL: srv.URL + "/?q={domain}"}}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.runner.fn = quiet
	f.engine.Runner = both{ToolRunner{Sources: r}, f.runner}
	return l
}

func (f *fixture) ask(change func(*config.Profile), inputs ...string) model.Job {
	f.t.Helper()
	p := config.Default().Profiles["standard"]
	p.Tools, p.Sources, p.ExpandHosts, p.Retries, p.RatePerHost, p.RateTotal = []string{"osint"}, []string{"library"}, 0, 0, 1000, 10000
	if change != nil {
		change(&p)
	}
	var ts []model.Target
	for _, in := range inputs {
		ts = append(ts, target.Parse(in))
	}
	j, _, err := f.engine.Create(f.t.Context(), Request{Program: f.prog, ProfileName: "test", Profile: p, Targets: ts,
		// An address that is not in scope is as good as none.
		Resolve: map[string]string{"example.com": "127.0.0.1", "www.example.com": "127.0.0.1", "shop.example.com": "127.0.0.1", "api.example.com": "127.0.0.1", "new.example.com": "127.0.0.1",
			"gone.example.com": "10.0.0.1", "127-0-0-1.example.com": "10.0.0.1"}})
	if err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *fixture) assets(j model.Job) (in, out []string) {
	f.t.Helper()
	if err := f.store.EachAsset(f.t.Context(), j.Seq, store.Filter{}, func(a model.Asset) error {
		if a.InScope {
			in = append(in, a.Host)
		} else {
			out = append(out, a.Host)
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return in, out
}

const known = `{"urls": ["https://api.example.com/v1/users?id=1", "https://admin.example.com/secret", "https://elsewhere.test/www.example.com"],
	"names": ["gone.example.com", "new.example.com", "www.example.com", "mail.example.org"]}`

func TestSourcesAreAsked(t *testing.T) {
	f := newFixture(t, "example.com", "*.example.com", "!admin.example.com", "db.corp.internal")
	l := f.library(known)
	// One question for both hosts, and none about an internal name or an address.
	j := f.ask(nil, "www.example.com", "https://shop.example.com/cart", "db.corp.internal", "127.0.0.1")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	if got := l.questions(); !slices.Equal(got, []string{"example.com"}) {
		t.Errorf("asked about %q", got)
	}
	urls := f.urls(j.ID)
	if _, ok := urls["https://api.example.com/v1/users?id=1"]; !ok {
		t.Errorf("URLs %v", urls)
	}
	for u := range urls {
		if strings.Contains(u, "admin.") || strings.Contains(u, "elsewhere") {
			t.Errorf("%s is out of scope", u)
		}
	}
	in, out := f.assets(j)
	if !slices.Equal(in, []string{"gone.example.com", "new.example.com", "www.example.com"}) && !slices.Equal(in, []string{"api.example.com", "gone.example.com", "new.example.com", "www.example.com"}) {
		t.Errorf("hosts in scope %q", in)
	}
	if !slices.Equal(out, []string{"admin.example.com"}) {
		t.Errorf("hosts out of scope %q", out)
	}
	tasks, err := f.store.Tasks(t.Context(), j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(tasks, func(t model.Task) bool { return t.Tool == adapter.OSINT })
	if s := tasks[i].Stats.Sources; len(s) != 1 || s[0].Name != "library" || s[0].State != source.StateAnswered || s[0].Requests != 1 {
		t.Errorf("stats %+v", tasks[i].Stats)
	}
}

// Without a rule for subdomains, a source is asked about the host alone.
func TestSourcesRespectASingleHost(t *testing.T) {
	f := newFixture(t, "example.com")
	l := f.library(known + " https://example.com/login")
	j := f.ask(nil, "example.com")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	if got := l.questions(); !slices.Equal(got, []string{"example.com"}) {
		t.Errorf("asked about %q", got)
	}
	in, _ := f.assets(j)
	if urls := f.urls(j.ID); len(urls) != 1 || len(urls["https://example.com/login"]) != 1 || slices.ContainsFunc(in, func(h string) bool { return h != "example.com" }) {
		t.Errorf("URLs %v, hosts %q", urls, in)
	}
}

// A host that only a source knows is crawled too, unless its name is dead.
func TestKnownHostsAreCrawled(t *testing.T) {
	f := newFixture(t, "example.com", "*.example.com", "!admin.example.com")
	f.library(strings.Repeat("127-0-0-1.example.com ", 3) + known)
	j := f.ask(func(p *config.Profile) { p.Tools, p.ExpandHosts = []string{"katana", "osint"}, 3 }, "example.com")
	f.run(t.Context(), j.ID)
	targets, err := f.store.Targets(t.Context(), j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	var added []string
	for _, tg := range targets {
		if tg.Kind == target.KindDiscovered {
			added = append(added, tg.Host)
		}
	}
	slices.Sort(added)
	if !slices.Equal(added, []string{"api.example.com", "new.example.com", "www.example.com"}) {
		t.Errorf("added %q", added)
	}
}

func TestSourcesThatFail(t *testing.T) {
	f := newFixture(t, "example.com", "*.example.com")
	l := f.library("")
	l.status = http.StatusForbidden
	j := f.ask(nil, "www.example.com")
	if st := f.run(t.Context(), j.ID); st != model.JobFailed {
		t.Errorf("state %s", st)
	}
	tasks, err := f.store.Tasks(t.Context(), j.Seq)
	if err != nil || len(tasks) != 1 || !strings.Contains(tasks[0].Error, "no source answered: 1 of 1 sources failed: library") {
		t.Errorf("tasks %+v, %v", tasks, err)
	}
	// An answer without anything in it is an answer.
	l.status = http.StatusOK
	j = f.ask(nil, "www.example.com")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Errorf("state %s", st)
	}
}

func TestNarrowedScopeStopsQuestions(t *testing.T) {
	f := newFixture(t, "example.com", "*.example.com", "example.org")
	l := f.library(known)
	j := f.ask(nil, "www.example.com", "example.org")
	f.setScope("example.org")
	f.run(t.Context(), j.ID)
	if got := l.questions(); !slices.Equal(got, []string{"example.org"}) {
		t.Errorf("asked about %q", got)
	}
}

func TestLanes(t *testing.T) {
	x := &execution{Engine: &Engine{Workers: 2}}
	for _, name := range []string{"katana", "urlfinder", "osint"} {
		a, err := adapter.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		x.tools = append(x.tools, a)
	}
	names := func() (out [][]string) {
		for _, l := range x.lanes() {
			out = append(out, l.tools)
		}
		return out
	}
	if got := names(); !reflect.DeepEqual(got, [][]string{{"orca", "katana"}, {"urlfinder"}, {"osint"}}) {
		t.Errorf("lanes %q", got)
	}
	if x.Workers = 1; len(names()) != 1 || names()[0] != nil {
		t.Errorf("one worker has the lanes %q", names())
	}
}
