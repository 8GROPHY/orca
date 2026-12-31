package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/urlx"
)

func TestFetch(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Security-Policy", "default-src 'self' https://api.in.test:8443/x; img-src *.cdn.test data: https: img.other.test; report-uri /csp")
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/big.js", "/big.js.map":
			io.WriteString(w, strings.Repeat("0123456789abcdef", (maxCapture+4096)/16))
		default:
			io.WriteString(w, "hello")
		}
	}))
	t.Cleanup(srv.Close)
	var rules []scope.Rule
	for _, s := range []string{"in.test", "127.0.0.1"} {
		r, err := scope.ParseRule(s, false)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	g, err := NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy(rules)}, RatePerHost: 1000, RateTotal: 1000,
		MaxRequestsPerHost: 5, Resolve: map[string]string{"in.test": "127.0.0.1"}, Headers: http.Header{"X-Program": {"acme"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	var contents []Content
	var redirects, names []string
	observed := 0
	hooks := Hooks{Content: func(c Content) { contents = append(contents, c) }, Observe: func(model.Observation) { observed++ },
		Redirect: func(_, to urlx.URL) { redirects = append(redirects, to.Path) }, Blocked: func(kind, _, _ string) { names = append(names, "blocked "+kind) },
		Named: func(_ urlx.URL, source, host string) { names = append(names, source+" "+host) }}
	base := strings.Replace(srv.URL, "127.0.0.1", "in.test", 1)

	for _, path := range []string{"/a", "/a", "/moved", "/big.js", "/big.js.map"} { // the second /a is already open
		if err := g.Fetch(t.Context(), base+path, hooks); err != nil {
			t.Fatal(path, err)
		}
	}
	if len(contents) != 4 || observed != 4 || hits.Load() != 4 {
		t.Fatalf("%d contents, %d observed, %d requests", len(contents), observed, hits.Load())
	}
	if c := contents[0]; string(c.Body) != "hello" || c.Truncated || c.Status != 200 {
		t.Errorf("page: %q %v", c.Body, c.Truncated)
	}
	if !slices.Equal(redirects, []string{"/target"}) {
		t.Errorf("redirects %q", redirects)
	}
	if c := contents[2]; len(c.Body) != maxCapture || !c.Truncated {
		t.Errorf("large script: %d bytes, truncated %v", len(c.Body), c.Truncated)
	}
	if c := contents[3]; len(c.Body) != maxCapture+4096 || c.Truncated {
		t.Errorf("large source map: %d bytes, truncated %v", len(c.Body), c.Truncated)
	}
	// The test certificate is for example.com. Each host is reported once.
	if want := []string{"certificate example.com", "content-security-policy api.in.test", "content-security-policy img.other.test"}; !slices.Equal(names, want) {
		t.Errorf("named %q, want %q", names, want)
	}
	names = nil
	if err := g.Fetch(t.Context(), "https://out.test/", hooks); err == nil || !slices.Equal(names, []string{"blocked " + BlockScope}) {
		t.Errorf("out of scope: %v, %q", err, names)
	}
	if err := g.Fetch(t.Context(), base+"/last", hooks); err != nil {
		t.Fatal(err)
	}
	if err := g.Fetch(t.Context(), base+"/over", hooks); err == nil || !slices.Contains(names, "blocked "+BlockBudget) || hits.Load() != 5 {
		t.Errorf("budget: %v, %q, %d requests", err, names, hits.Load())
	}
}
