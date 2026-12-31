package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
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
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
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

// TestRepeatedPage checks that a tool gets a page without its content, and so
// without its links, when the hook knows it, and that ORCA still gets all of it.
func TestRepeatedPage(t *testing.T) {
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	fmt.Fprint(z, "<a href=/x>again</a>")
	z.Close()
	long := strings.Repeat("0123456789abcdef", (maxCapture+4096)/16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/packed":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(packed.Bytes())
		case "/data":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "again")
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "again")
		case "/long":
			io.WriteString(w, long)
		case "/new":
			io.WriteString(w, "new")
		case "/cut":
			w.Header().Set("Content-Length", "100000")
			io.WriteString(w, long[:50000])
		default:
			io.WriteString(w, "again")
		}
	}))
	t.Cleanup(srv.Close)
	rule, err := scope.ParseRule("127.0.0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy([]scope.Rule{rule})}, RatePerHost: 1000, RateTotal: 1000, MaxRequestsPerHost: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	seen := make(chan Content, 20)
	p, err := g.Start(t.Context(), Hooks{Content: func(c Content) { seen <- c }, Repeated: func(c Content) bool { return c.URL.Path != "/new" }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	pu, _ := url.Parse(p.URL())
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableCompression: true}}
	t.Cleanup(c.CloseIdleConnections)
	for _, tc := range []struct {
		path       string
		tool, orca int // bytes that each of them gets
	}{
		{"/page", 0, 5}, {"/packed", 0, packed.Len()}, {"/new", 3, 3}, {"/data", 5, 5}, {"/missing", 5, 5}, {"/long", len(long), maxCapture}, {"/cut", 50000, 50000},
	} {
		resp, err := c.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if len(body) != tc.tool || (err != nil) != (tc.path == "/cut") {
			t.Errorf("%s: the tool got %d bytes, want %d, %v", tc.path, len(body), tc.tool, err)
		}
		if tc.tool == 0 && (resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Type") != "text/html") {
			t.Errorf("%s: %d %v", tc.path, resp.StatusCode, resp.Header)
		}
		got := <-seen
		if len(got.Body) != tc.orca || got.Truncated != (tc.path == "/cut" || tc.path == "/long") || (got.Header.Get("Content-Encoding") != "") != (tc.path == "/packed") {
			t.Errorf("%s: ORCA got %d bytes, truncated %v, %v", tc.path, len(got.Body), got.Truncated, got.Header)
		}
	}
}
