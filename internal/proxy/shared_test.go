package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/urlx"
)

// site is a server whose requests are counted, and a gate in front of it.
type site struct {
	t    *testing.T
	gate *Gate
	base string

	mu   sync.Mutex
	hits map[string]int // by path
}

func newSite(t *testing.T, budget int, answer http.HandlerFunc) *site {
	t.Helper()
	s := &site{t: t, hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		s.mu.Unlock()
		answer(w, r)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.base = "http://in.test:" + u.Port()
	var rules []scope.Rule
	for text, exclude := range map[string]bool{"in.test": false, "127.0.0.1": false, s.base + "/private/*": true} {
		r, err := scope.ParseRule(text, exclude)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	s.gate, err = NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy(rules)}, RatePerHost: 1000, RateTotal: 1000,
		MaxRequestsPerHost: budget, Resolve: map[string]string{"in.test": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.gate.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func (s *site) requests(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

// crawler is a client with a proxy of its own, and what its hooks were told.
type crawler struct {
	t      *testing.T
	site   *site
	client *http.Client

	mu                                          sync.Mutex
	shared, sent, observed, contents, redirects int
	blocked                                     []string
}

func (s *site) crawler() *crawler {
	s.t.Helper()
	c := &crawler{t: s.t, site: s}
	count := func(n *int) { c.mu.Lock(); *n++; c.mu.Unlock() }
	p, err := s.gate.Start(s.t.Context(), Hooks{
		Shared:   func() { count(&c.shared) },
		Request:  func() { count(&c.sent) },
		Observe:  func(model.Observation) { count(&c.observed) },
		Content:  func(Content) { count(&c.contents) },
		Redirect: func(_, _ urlx.URL) { count(&c.redirects) },
		Blocked:  func(kind, _, _ string) { c.mu.Lock(); c.blocked = append(c.blocked, kind); c.mu.Unlock() },
	})
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(p.Close)
	u, err := url.Parse(p.URL())
	if err != nil {
		s.t.Fatal(err)
	}
	c.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s.t.Cleanup(c.client.CloseIdleConnections)
	return c
}

// get returns the status, a header of the test server, and the body. Headers
// are pairs of a name and a value.
func (c *crawler) get(path string, headers ...string) string {
	return c.do(http.MethodGet, path, headers...)
}

func (c *crawler) do(method, path string, headers ...string) string {
	req, err := http.NewRequestWithContext(c.t.Context(), method, c.site.base+path, nil)
	if err != nil {
		c.t.Error(err)
		return ""
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "error"
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "error"
	}
	return resp.Status + " " + resp.Header.Get("X-Test") + " " + resp.Header.Get("Content-Encoding") + " " + string(body)
}

func TestCrawlersShareAnswers(t *testing.T) {
	long := strings.Repeat("0123456789abcdef", (maxCapture+4096)/16)
	s := newSite(t, 1000, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Test", "value")
		h.Set("Content-Type", "text/html")
		kind, _, _ := strings.Cut(r.URL.Path[1:], "/")
		switch "/" + kind {
		case "/moved":
			h.Set("Location", "/")
			w.WriteHeader(http.StatusFound)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/busy":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/any":
			h.Set("Vary", "*")
		case "/language":
			h.Set("Vary", "Accept-Language, User-Agent")
		case "/session":
			h.Set("Set-Cookie", "id=1")
		case "/account":
			h.Set("Vary", "cookie")
		case "/packed":
			h.Set("Content-Encoding", "br")
		case "/long":
			io.WriteString(w, long)
			return
		case "/cut":
			h.Set("Content-Length", "100000")
		}
		if r.URL.Path != "/moved" {
			io.WriteString(w, "page "+r.URL.RequestURI())
		}
	})
	for _, c := range []struct {
		path          string
		first, second []string // headers
		requests      int
	}{
		{"/", nil, nil, 1},
		{"/a?b=1", []string{"User-Agent", "one"}, []string{"User-Agent", "two"}, 1},
		{"/moved", nil, nil, 1},
		{"/missing", nil, nil, 1},
		{"/forbidden", nil, nil, 2},
		{"/busy", nil, nil, 2},
		{"/broken", nil, nil, 2},
		{"/any", nil, nil, 2},
		{"/language", []string{"Accept-Language", "en", "User-Agent", "one"}, []string{"Accept-Language", "en", "User-Agent", "two"}, 1},
		{"/language/2", []string{"Accept-Language", "en"}, []string{"Accept-Language", "ar"}, 2},
		{"/session", nil, nil, 1},
		{"/session/2", nil, []string{"Cookie", "id=2"}, 2},
		{"/account", nil, []string{"Cookie", "id=2"}, 2},
		{"/plain", nil, []string{"Cookie", "id=2"}, 1},
		{"/packed", []string{"Accept-Encoding", "gzip, br"}, []string{"Accept-Encoding", "br"}, 1},
		{"/packed/2", []string{"Accept-Encoding", "gzip, br"}, []string{"Accept-Encoding", "gzip"}, 2},
		{"/part", nil, []string{"Range", "bytes=0-1"}, 2},
		{"/changed", nil, []string{"If-None-Match", "x"}, 2},
		{"/login", nil, []string{"Authorization", "x"}, 2},
		{"/long", nil, nil, 2}, // more than what is kept of a page
		{"/cut", nil, nil, 2},
	} {
		path, _, _ := strings.Cut(c.path, "?")
		a, b := s.crawler(), s.crawler()
		one, two := a.get(c.path, c.first...), b.get(c.path, c.second...)
		if one != two {
			t.Errorf("%s: the crawlers got %.80q and %.80q", c.path, one, two)
		}
		if n := s.requests(path); n != c.requests {
			t.Errorf("%s with %q and %q: %d requests, want %d", c.path, c.first, c.second, n, c.requests)
		}
		shared := 2 - c.requests
		a.mu.Lock()
		b.mu.Lock()
		if a.shared+b.shared != shared || a.sent+b.sent != 2-shared || a.observed+b.observed != 2-shared {
			t.Errorf("%s: %d+%d shared, %d+%d sent, %d+%d observed, want %d shared", c.path, a.shared, b.shared, a.sent, b.sent, a.observed, b.observed, shared)
		}
		if n := a.contents + b.contents; n != 2-shared {
			t.Errorf("%s: the content was read %d times", c.path, n)
		}
		if path == "/moved" && (a.redirects != 1 || b.redirects != 1) { // what belongs to the crawler is still told
			t.Errorf("%d and %d redirects", a.redirects, b.redirects)
		}
		a.mu.Unlock()
		b.mu.Unlock()
	}

	// Only plain requests for a page are shared.
	a, b := s.crawler(), s.crawler()
	a.do(http.MethodHead, "/head")
	b.do(http.MethodHead, "/head")
	if n := s.requests("/head"); n != 2 {
		t.Errorf("%d HEAD requests, want 2", n)
	}
}

// Shared pages cost nothing of the budget, and everything else is as strict as
// before.
func TestSharingKeepsTheLimits(t *testing.T) {
	s := newSite(t, 2, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	a, b := s.crawler(), s.crawler()
	for _, path := range []string{"/1", "/2", "/3", "/private/x"} {
		a.get(path)
		b.get(path)
	}
	for _, c := range []*crawler{a, b} {
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	a.blocked, b.blocked = slices.Compact(a.blocked), slices.Compact(b.blocked) // a client may try again when the proxy hangs up
	want := []string{BlockBudget, BlockScope}
	if !slices.Equal(a.blocked, want) || !slices.Equal(b.blocked, want) || a.sent != 2 || b.sent != 0 || b.shared != 2 {
		t.Errorf("blocked %q and %q, sent %d and %d, shared %d", a.blocked, b.blocked, a.sent, b.sent, b.shared)
	}
	if n := s.requests("/3") + s.requests("/private/x"); n != 0 {
		t.Errorf("%d requests that the limits forbid", n)
	}
}

// Crawlers that ask at the same time wait for one answer, but not forever.
func TestCrawlersWaitForOneAnswer(t *testing.T) {
	release := make(chan struct{})
	s := newSite(t, 1000, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hangs" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		io.WriteString(w, "ok")
	})
	defer close(release)
	a, b := s.crawler(), s.crawler()
	var wg sync.WaitGroup
	for range 5 {
		for _, c := range []*crawler{a, b} {
			wg.Go(func() {
				if got := c.get("/slow"); !strings.HasSuffix(got, "ok") {
					t.Errorf("got %q", got)
				}
			})
		}
	}
	wg.Wait()
	if n := s.requests("/slow"); n != 1 {
		t.Errorf("%d requests for one page", n)
	}

	s.gate.shared.wait = 20 * time.Millisecond
	go a.get("/hangs")
	for s.requests("/hangs") == 0 {
		time.Sleep(time.Millisecond)
	}
	go b.get("/hangs")
	for deadline := time.Now().Add(5 * time.Second); s.requests("/hangs") < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the second crawler waits for the first one's answer")
		}
	}
}

func TestSharedPagesAreBoundedAndRemoved(t *testing.T) {
	s := newSite(t, 1000, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat(r.URL.Path[1:], 1000))
	})
	s.gate.shared.limit = 3000
	a, b := s.crawler(), s.crawler()
	for _, path := range []string{"/1", "/2", "/3", "/4"} {
		if one, two := a.get(path), b.get(path); one != two {
			t.Errorf("%s: different answers", path)
		}
	}
	if s.requests("/1") != 1 || s.requests("/4") != 2 || s.gate.shared.size > 3000 {
		t.Errorf("requests %v, %d bytes", s.hits, s.gate.shared.size)
	}
	name := s.gate.shared.file.Name()
	if err := s.gate.Close(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Errorf("%s is still there (%v)", name, err)
	}
	if a.get("/1"); s.requests("/1") != 2 {
		t.Error("a closed gate still shares pages")
	}
}
