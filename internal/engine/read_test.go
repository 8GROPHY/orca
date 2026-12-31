package engine

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// quiet is a crawler that opens its seed and reports nothing else.
func quiet(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
	return adapter.Result{}, emit(s.Seed)
}

func (f *fixture) createWith(change func(*config.Profile), inputs ...string) model.Job {
	f.t.Helper()
	p := config.Default().Profiles["standard"]
	p.Tools, p.ExpandHosts, p.RatePerHost, p.RateTotal, p.Retries = []string{"katana"}, 0, 1000, 10000, 1
	change(&p)
	var ts []model.Target
	for _, in := range inputs {
		ts = append(ts, target.Parse(in))
	}
	j, _, err := f.engine.Create(f.t.Context(), Request{Program: f.prog, ProfileName: "test", Profile: p, Targets: ts,
		Resolve: map[string]string{"example.test": "127.0.0.1", "api.example.test": "127.0.0.1", "app.example.test": "127.0.0.1", "cdn.example.test": "127.0.0.1"}})
	if err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *fixture) tools(id, tool string) []string {
	var out []string
	for u, tools := range f.urls(id) {
		if slices.Contains(tools, tool) {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return out
}

// Scripts and source maps name endpoints that no page links to.
func TestEndpointsInScripts(t *testing.T) {
	f := newFixture(t)
	port := f.base[strings.LastIndexByte(f.base, ':'):]
	f.pages = map[string]string{
		"/app.js": `fetch("/api/users?page=1"); axios.post("/api/login", {user, pass}); fetch("https://elsewhere.test/x"); fetch("http://api.example.test` + port + `/v2/items");
			fetch("` + f.base + `/api/${id}/edit")
			//# sourceMappingURL=app.js.map`,
		"/app.js.map": `{"version":3,"sources":["webpack:///./src/admin.ts"],"sourcesContent":["// admin\nexport const purge = () => http.delete('/api/cache');\nconst k = '` + leakedKey + `'"],"mappings":""}`,
	}
	f.runner.fn = quiet
	j := f.createWith(func(*config.Profile) {}, f.base+"/app.js")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	want := []string{"/api/cache", "/api/login", "/api/users?page=1", "/app.js.map", "http://api.example.test" + port + "/v2/items"}
	if got := f.tools(j.ID, adapter.Builtin); !slices.Equal(got, want) {
		t.Errorf("URLs from scripts %q\nwant %q", got, want)
	}
	if hits := map[string]int{"/app.js": 1, "/app.js.map": 1}; !maps.Equal(f.hits, hits) {
		t.Errorf("requests %v, want %v", f.hits, hits)
	}
	routes, err := f.store.Routes(t.Context(), j.Seq, store.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range routes {
		got = append(got, strings.TrimSpace(r.Method+" "+strings.TrimPrefix(r.Target, f.base)+" "+strings.Join(r.Params, ",")+" "+r.File))
	}
	if want := []string{"GET http://api.example.test" + port + "/v2/items", "GET /api/users page", "GET /api/{id}/edit", "DELETE /api/cache  src/admin.ts", "POST /api/login pass,user"}; !slices.Equal(got, sortedLike(got, want)) {
		t.Errorf("routes %q\nwant %q", got, want)
	}
	var rejected []string
	if err := f.store.EachRejected(t.Context(), j.Seq, func(r model.Rejected) error { rejected = append(rejected, r.URL+" "+r.Tool); return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rejected, []string{"https://elsewhere.test/x orca"}) {
		t.Errorf("rejected %q", rejected)
	}
	pages, err := f.store.ContentMatches(t.Context(), j.Seq, store.Filter{})
	if err != nil || len(pages) != 1 || pages[0].URL.Path != "/app.js.map" || pages[0].Matches[0].File != "src/admin.ts" || pages[0].Matches[0].Line != 3 {
		t.Errorf("leak in a source map: %+v %v", pages, err)
	}
	if st, err := f.store.Stats(t.Context(), j.Seq); err != nil || st.MultiTool != 0 || st.Requests != 2 {
		t.Errorf("stats %+v %v", st, err)
	}
}

// sortedLike returns want in the order of got when both hold the same items,
// and want itself otherwise.
func sortedLike(got, want []string) []string {
	a, b := slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))
	if slices.Equal(a, b) {
		return got
	}
	return want
}

// A script on another server talks to the server of the page that runs it.
func TestScriptOnAnotherServer(t *testing.T) {
	f := newFixture(t)
	port := f.base[strings.LastIndexByte(f.base, ':'):]
	app, cdn := "http://app.example.test"+port, "http://cdn.example.test"+port
	f.pages = map[string]string{
		"/index.html": `<title>Shop</title><script src="` + cdn + `/lib.js"></script>`,
		"/lib.js":     "fetch('/api/cart')\n//# sourceMappingURL=lib.js.map",
		"/lib.js.map": `{"version":3,"sources":["src/a.ts"],"sourcesContent":["fetch('/api/hidden')"],"mappings":""}`,
	}
	f.engine.Workers = 1
	f.runner.fn = quiet
	j := f.createWith(func(p *config.Profile) { p.ExpandHosts = 5 }, app+"/index.html", cdn+"/lib.js")
	f.run(t.Context(), j.ID)
	if got, want := f.tools(j.ID, adapter.Builtin), []string{app + "/api/cart", app + "/api/hidden", cdn + "/lib.js.map"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Probing opens each endpoint that was found and never opened once, but none
// that could change something.
func TestProbe(t *testing.T) {
	f := newFixture(t)
	f.pages = map[string]string{"/app.js": `fetch("/api/a"); fetch("/api/logout"); axios.post("/api/write"); fetch("/logo.png")`}
	f.runner.fn = func(_ context.Context, tool string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		for _, p := range []string{"/old?id=1", "/old?id=2", "/user/delete/5", "/reset?token=abc", "/x?action=remove", "/.git/config", "/app.js"} {
			if err := emit(f.base + p); err != nil {
				return adapter.Result{}, err
			}
		}
		return adapter.Result{}, nil
	}
	j := f.createWith(func(p *config.Profile) { p.ProbeURLs = 3 }, f.base+"/app.js")
	if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
		t.Fatalf("state %s", st)
	}
	if want := map[string]int{"/app.js": 1, "/api/a": 1, "/old": 1, "/.git/config": 1}; !maps.Equal(f.hits, want) {
		t.Errorf("requests %v, want %v", f.hits, want)
	}
	tasks, err := f.store.Tasks(t.Context(), j.Seq)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(tasks, func(t model.Task) bool { return t.Tool == adapter.Builtin })
	if i < 0 || tasks[i].Purpose != model.PurposeProbe || tasks[i].Stats.Findings != 3 || !strings.HasSuffix(tasks[i].URLs[0], "/.git/config") {
		t.Errorf("tasks %+v", tasks)
	}
}

// Probing gives up on a host that does not answer, and says so.
func TestProbeOfASilentHost(t *testing.T) {
	f := newFixture(t)
	f.engine.Workers = 1
	f.runner.fn = func(_ context.Context, _ string, s adapter.Spec, _ int, emit func(string) error) (adapter.Result, error) {
		for _, p := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
			if err := emit("http://example.test:1/" + p); err != nil {
				return adapter.Result{}, err
			}
		}
		return adapter.Result{}, nil
	}
	j := f.createWith(func(p *config.Profile) { p.ProbeURLs, p.Concurrency = 100, 1 }, f.base+"/")
	if st := f.run(t.Context(), j.ID); st != model.JobPartial {
		t.Fatalf("state %s", st)
	}
	st, err := f.store.Stats(t.Context(), j.Seq)
	// Each of the two attempts may already have handed over one more address
	// when it notices the silence.
	if err != nil || st.Requests < 1+2*maxSilence || st.Requests > 1+2*(maxSilence+1) {
		t.Errorf("%d requests, %v", st.Requests, err)
	}
}

// Code that builds addresses from a name gives results only where the site
// answers differently from an address that cannot exist.
func TestGuess(t *testing.T) {
	f := newFixture(t)
	f.pages = map[string]string{
		"/app.js":           `fetch(API_URL + "/users"); fetch(API_URL + "/ghost"); axios.post(API_URL + "/orders"); fetch(API_URL + "/deleteAll"); fetch(OTHER + "/status.json")`,
		"/config.js":        `const API_URL = "/backend/v1";`,
		"/backend/v1/users": `[{"id": 1}]`, "/backend/v1/orders": "[]", "/backend/v1/deleteAll": "done", "/status.json": `{"up": true}`,
	}
	f.runner.fn = quiet
	for _, probe := range []int{0, 10} {
		clear(f.hits)
		j := f.createWith(func(p *config.Profile) { p.ProbeURLs = probe }, f.base+"/app.js", f.base+"/config.js")
		if st := f.run(t.Context(), j.ID); st != model.JobCompleted {
			t.Fatalf("state %s", st)
		}
		want := []string{"/backend/v1"} // named by the script itself
		hits := map[string]int{"/app.js": 1, "/config.js": 1}
		if probe > 0 {
			want = append(want, "/backend/v1/users", "/status.json")
			maps.Copy(hits, map[string]int{"/backend/v1": 1, "/backend/v1/users": 1, "/backend/v1/ghost": 1, "/status.json": 1})
		}
		if got := f.tools(j.ID, adapter.Builtin); !slices.Equal(got, want) {
			t.Errorf("probe %d: found %q, want %q", probe, got, want)
		}
		// Each of the two folders is also asked once for what does not exist.
		unknown := 0
		for p, n := range f.hits {
			if hits[p] != n {
				unknown += n
			}
		}
		if unknown != len(want)-1 {
			t.Errorf("probe %d: requests %v", probe, f.hits)
		}
	}
}

func TestBasesOfASite(t *testing.T) {
	p := newPages()
	parse := func(s string) urlx.URL {
		u, err := urlx.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	page, script, other := parse("https://a.test/x"), parse("https://cdn.test/app.js"), parse("https://b.test/app.js")
	p.runs(page, []string{script.Normalized})
	p.learn(script, map[string]string{"API": "/api", "HOST": "", "MIXED": "/one"})
	p.learn(page, map[string]string{"API": "/api", "MIXED": "/two"})
	p.learn(page, map[string]string{"MIXED": "/one"})
	p.learn(other, map[string]string{"API": "/other"})
	for name, want := range map[string]string{"API": "/api true", "HOST": " true", "MIXED": "", "NONE": ""} {
		got, ok := p.base("https://a.test", name)
		if text := got + " true"; ok != (want != "") || ok && text != want {
			t.Errorf("%s = %q %v, want %q", name, got, ok, want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	print := func(kind, path, body string) string {
		u, err := urlx.Parse("https://a.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		return fingerprint(proxy.Content{URL: u, Header: http.Header{"Content-Type": {kind}}}, []byte(body))
	}
	page := print("text/html", "/one", `<form action="/one"><input value="Zk3kq0aXw81bTq9LmN2p"><i>1798739000123</i>Hello</form>`)
	if got := print("Text/HTML; charset=utf-8", "/two", `<form action="/two"><input value="q8JmX72LpAz0Rt5VbYcD"><i>1798739999999</i>Hello</form>`); got != page {
		t.Error("a token, a time and the address made a difference")
	}
	if got := print("text/html", "/one", `<form action="/one"><input value="Zk3kq0aXw81bTq9LmN2p"><i>1798739000123</i>Goodbye</form>`); got == page {
		t.Error("another text made no difference")
	}
	if print("text/html", "/", "internationalization") == print("text/html", "/", "characteristically") {
		t.Error("long words made no difference")
	}
	if print("text/javascript", "/a.js", `v="1798739000123"`) == print("text/javascript", "/a.js", `v="1798739000124"`) {
		t.Error("a changed script went unnoticed")
	}
}

func TestRepeatedPages(t *testing.T) {
	s := &sink{}
	seen := func(path, body string) bool {
		u, err := urlx.Parse("https://a.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		return s.repeated(proxy.Content{URL: u, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(body)})
	}
	for i := range maxCopies + 3 {
		if got := seen(fmt.Sprintf("/a/%d", i), "app"); got != (i >= maxCopies) {
			t.Errorf("copy %d: %v", i, got)
		}
	}
	if seen("/a/0", "app") || seen("/a/0?page=2", "app") || seen("/b", "another page") || seen("/c", "") {
		t.Error("a page that is no copy counts as one")
	}
}

func TestHarmless(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://a.test/api/users": true, "https://a.test/deleted-items": true, "https://a.test/api/verify-email/1": false, "https://a.test/logout": false, "https://a.test/log-out": false,
		"https://a.test/a.php?do=delete": false, "https://a.test/a.php?delete=1": false, "https://a.test/a?key=abc": false, "https://a.test/a.woff2": false, "wss://a.test/ws": false, "https://a.test/account/reset": false,
		"https://a.test/api/deleteUser": false, "https://a.test/rest/saveLoginIp": false, "https://a.test/api/logOut": false, "https://a.test/api/userAddress": true, "https://a.test/a?action=sendMail": false,
	} {
		u, err := urlx.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := harmless(u); got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
}
