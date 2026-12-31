package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// spa is a single-page app. It answers every address that it doesn't know with
// the same page, and its API is named only in scripts and in the description.
type spa struct{ updated atomic.Bool }

func (a *spa) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	send := func(kind, body string) {
		w.Header().Set("Content-Type", kind)
		io.WriteString(w, body)
	}
	switch r.URL.Path {
	case "/main.js":
		more := ""
		if a.updated.Load() {
			more = `exportAll(){return this.http.get(this.host+"/admin/export")}`
		}
		send("text/javascript", `class S{server=env.API_URL;host=this.server+"/users";constructor(h){this.http=h}
			me(){return this.http.get(this.host+"/me")} ghost(){return this.http.get(this.host+"/ghost")} drop(e){return this.http.delete(this.host+"/"+e)}`+more+`}
			fetch("/openapi.json");
			//# sourceMappingURL=main.js.map`)
	case "/chunk.js":
		send("text/javascript", `var env={API_URL:"/backend/v1"};`)
	case "/main.js.map":
		send("application/json", `{"version":3,"sources":["webpack:///src/report.ts"],"sourcesContent":["// for the team only\nexport const report = () => axios.post('/internal/report', {from, until});\nconst key = '`+leakedKey+`';"],"mappings":""}`)
	case "/openapi.json":
		send("application/json", `{"openapi":"3.0.0","info":{"title":"Shop","version":"1"},"paths":{"/shop/items":{"get":{"parameters":[{"name":"sort","in":"query","schema":{}}]}}}}`)
	case "/backend/v1/users/me", "/shop/items":
		send("application/json", `{"id":7}`)
	case "/backend/v1/users/admin/export":
		send("application/json", `[{"id":7}]`)
	default:
		if strings.HasPrefix(r.URL.Path, "/backend/") {
			http.Error(w, `{"error":"no such address: `+r.URL.Path+`"}`, http.StatusBadRequest)
			return
		}
		send("text/html", `<!doctype html><title>Shop</title><link rel="icon" type="image/x-icon" href="favicon.ico"><a href="about">about</a>
			<form action="/newsletter" method="post"><input name="email"></form><script src="chunk.js"></script><script src="main.js"></script>`)
	}
}

func lines(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }

// TestSinglePageApp follows the way of a hunter: a first run, a look at what
// it found, and an alert when the app changes.
func TestSinglePageApp(t *testing.T) {
	alerts := make(chan string, 5)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		alerts <- string(b)
	}))
	t.Cleanup(hook.Close)
	s, run := workspace(t, "notify: {url: "+hook.URL+", format: json, min_score: 0}")
	must := func(stdin string, args ...string) string {
		t.Helper()
		code, out := run(stdin, args...)
		if code != 0 {
			t.Fatalf("orca %q: exit code %d", args, code)
		}
		return out
	}
	must("", "program", "create", "spa")
	must("spa.test\n"+loopback+"\n", "scope", "add", "--program", "spa", "--file", "-")
	must("", "recon", "--program", "spa", "--target", "https://spa.test/", "--tools", "katana,gospider", "--profile", "e2e", "--probe", "--no-export")

	s.mu.Lock()
	total := 0
	for path, n := range s.hits {
		if total += n; strings.HasPrefix(path, "spa.test/backend/v1/users/") && strings.HasSuffix(path, "}") {
			t.Errorf("an address with a gap was requested: %s", path)
		}
	}
	s.mu.Unlock()
	if total > 150 {
		t.Errorf("%d requests: the crawlers got lost in copies of the same page", total)
	}
	urls := lines(must("", "results", "urls", "--endpoints"))
	for path, want := range map[string]bool{
		"/backend/v1/users/me": true, "/openapi.json": true, "/shop/items": true, "/main.js.map": true, "/internal/report": true, "/newsletter": true,
		"/backend/v1/users/ghost": false, // the server says that it does not exist
	} {
		if slices.Contains(urls, "https://spa.test"+path) != want {
			t.Errorf("%s in the results: %v\n%s", path, !want, strings.Join(urls, "\n"))
		}
	}
	routes := must("", "results", "routes")
	for _, want := range []string{"DELETE", "/internal/report", "src/report.ts", "/ghost"} {
		if !strings.Contains(routes, want) {
			t.Errorf("no %q in the endpoints named in code:\n%s", want, routes)
		}
	}
	if params := lines(must("", "results", "wordlist", "--kind", "params")); !slices.Contains(params, "until") || !slices.Contains(params, "sort") || !slices.Contains(params, "email") {
		t.Errorf("parameters %q", params)
	}
	var api struct {
		Paths map[string]map[string]any
	}
	if err := json.Unmarshal([]byte(must("", "results", "openapi", "--host", "spa.test")), &api); err != nil {
		t.Fatal(err)
	}
	if api.Paths["/internal/report"]["post"] == nil || api.Paths["/shop/items"]["get"] == nil || api.Paths["/backend/v1/users/me"]["get"] == nil {
		t.Errorf("the API description misses an endpoint: %v", api.Paths)
	}

	must("", "monitor", "--program", "spa", "--once", "--no-export")
	if len(alerts) != 0 {
		t.Errorf("an alert without a change: %s", <-alerts)
	}
	s.app.updated.Store(true)
	if out := must("", "monitor", "--program", "spa", "--once", "--no-export"); !strings.Contains(out, "/backend/v1/users/admin/export") {
		t.Error("the new endpoint is not in the output")
	}
	select {
	case a := <-alerts:
		if !strings.Contains(a, "https://spa.test/backend/v1/users/admin/export") {
			t.Errorf("the alert misses the new endpoint: %s", a)
		}
	default:
		t.Error("no alert about the new endpoint")
	}
}
