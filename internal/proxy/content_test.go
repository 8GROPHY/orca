package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/scope"
)

// TestContentHook checks that ORCA sees exactly what a tool received: the same
// bytes, for the same requests, and nothing else.
func TestContentHook(t *testing.T) {
	long := strings.Repeat("0123456789abcdef", (maxCapture+4096)/16)
	requests := make(chan string, 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.URL.Path
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/long":
			io.WriteString(w, long)
		case "/packed":
			w.Header().Set("Content-Encoding", "br")
			io.WriteString(w, "packed")
		case "/cut":
			w.Header().Set("Content-Length", "100000")
			io.WriteString(w, long[:50000])
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, "denied")
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(srv.Close)
	rule, err := scope.ParseRule("in.test", false)
	if err != nil {
		t.Fatal(err)
	}
	local, err := scope.ParseRule("127.0.0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy([]scope.Rule{rule, local})}, RatePerHost: 1000, RateTotal: 1000,
		MaxRequestsPerHost: 1000, Resolve: map[string]string{"in.test": "127.0.0.1", "out.test": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	seen := make(chan Content, 20)
	p, err := g.Start(t.Context(), Hooks{Content: func(c Content) { seen <- c }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	pu, _ := url.Parse(p.URL())
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableCompression: true}}
	t.Cleanup(c.CloseIdleConnections)
	base := strings.Replace(srv.URL, "127.0.0.1", "in.test", 1)

	for _, tc := range []struct {
		path, encoding string
		status, size   int
		truncated      bool
	}{
		{"/page", "", 200, 2, false},
		{"/denied", "", 403, 6, false},
		{"/packed", "br", 200, 6, false},
		{"/long", "", 200, maxCapture, true},
		{"/cut", "", 200, 50000, true},
	} {
		resp, err := c.Get(base + tc.path)
		if err != nil {
			t.Fatal(tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if (err != nil) != (tc.path == "/cut") {
			t.Errorf("%s: the tool read %d bytes, %v", tc.path, len(body), err)
		}
		if tc.path == "/long" && string(body) != long {
			t.Errorf("the tool received %d of %d bytes", len(body), len(long))
		}
		got := <-seen
		if got.URL.Normalized != base+tc.path || got.Method != "GET" || got.Status != tc.status || got.Header.Get("Content-Type") != "text/plain" || got.Header.Get("Content-Encoding") != tc.encoding ||
			len(got.Body) != tc.size || got.Truncated != tc.truncated {
			t.Errorf("%s: %s %d %q %q, %d bytes, truncated %v", tc.path, got.URL.Normalized, got.Status, got.Header.Get("Content-Type"), got.Header.Get("Content-Encoding"), len(got.Body), got.Truncated)
		}
		<-requests
	}

	// Neither a HEAD request nor one that the scope blocks has content.
	resp, err := c.Head(base + "/page")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp, err := c.Get(strings.Replace(base, "in.test", "out.test", 1) + "/page"); err == nil {
		resp.Body.Close()
	}
	c.CloseIdleConnections()
	p.Close() // waits for the hooks
	if len(seen) != 0 {
		t.Errorf("content of %s %s", (<-seen).Method, base)
	}
	if len(requests) != 1 { // the HEAD request in scope
		t.Errorf("%d more requests than the tool sent", len(requests)-1)
	}
}
