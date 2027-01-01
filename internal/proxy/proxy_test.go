package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/urlx"
)

type record struct {
	mu        sync.Mutex
	hits      []string // requests that reached a server
	blocked   []string
	observed  []model.Observation
	redirects []string
}

func (r *record) lock(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	t.Cleanup(r.mu.Unlock) // runs before the proxy closes, which waits for hooks
}

func (r *record) hooks() Hooks {
	return Hooks{
		Observe: func(o model.Observation) { r.mu.Lock(); r.observed = append(r.observed, o); r.mu.Unlock() },
		Redirect: func(_, to urlx.URL) {
			r.mu.Lock()
			r.redirects = append(r.redirects, to.Normalized)
			r.mu.Unlock()
		},
		Blocked: func(kind, raw, _ string) { r.mu.Lock(); r.blocked = append(r.blocked, kind+" "+raw); r.mu.Unlock() },
	}
}

func setup(t *testing.T, tlsServer bool, cfg GateConfig, rules ...string) (*record, *http.Client, string) {
	t.Helper()
	rec := &record{}
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.hits = append(rec.hits, r.Host+r.RequestURI+" "+r.Header.Get("X-Bounty"))
		rec.mu.Unlock()
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "ok")
	})
	srv := httptest.NewUnstartedServer(mux)
	if tlsServer {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	var rs []scope.Rule
	for _, s := range rules {
		text, ex := strings.CutPrefix(s, "!")
		r, err := scope.ParseRule(text, ex)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	cfg.Policies = []*scope.Policy{scope.NewPolicy(rs)}
	if cfg.RatePerHost == 0 {
		cfg.RatePerHost, cfg.RateTotal = 1000, 1000
	}
	if cfg.MaxRequestsPerHost == 0 {
		cfg.MaxRequestsPerHost = 1000
	}
	cfg.Resolve = map[string]string{"in.test": "127.0.0.1", "out.test": "127.0.0.1", "sub.in.test": "127.0.0.1"}
	g, err := NewGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	p, err := g.Start(t.Context(), rec.hooks())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(g.CertPEM())
	pu, _ := url.Parse(p.URL())
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	t.Cleanup(c.CloseIdleConnections)
	su, _ := url.Parse(srv.URL)
	return rec, c, su.Scheme + "://in.test:" + su.Port()
}

func TestScopeIsEnforcedPerRequestAndOnRedirects(t *testing.T) {
	for _, secure := range []bool{false, true} {
		rec, c, base := setup(t, secure, GateConfig{Headers: http.Header{"X-Bounty": {"me"}}},
			"in.test", "127.0.0.1")
		get := func(u string) error {
			resp, err := c.Get(u)
			if err == nil {
				resp.Body.Close()
			}
			return err
		}
		out := strings.Replace(base, "in.test", "out.test", 1)
		if err := get(base + "/a?b=1"); err != nil {
			t.Fatal(err)
		}
		if get(out+"/x") == nil || get(base+"/r?to="+url.QueryEscape(out+"/stolen")) == nil {
			t.Fatal("out-of-scope request succeeded")
		}
		rec.mu.Lock()
		for _, h := range rec.hits {
			if strings.HasPrefix(h, "out.test") {
				t.Errorf("tls=%v: request reached an out-of-scope host: %s", secure, h)
			}
			if !strings.HasSuffix(h, " me") {
				t.Errorf("program header missing: %s", h)
			}
		}
		if len(rec.hits) != 2 || len(rec.observed) != 2 || rec.observed[0].Status != 200 || rec.observed[0].ContentType != "text/html" {
			t.Errorf("hits=%v observed=%+v", rec.hits, rec.observed)
		}
		if len(rec.redirects) != 1 || rec.redirects[0] != out+"/stolen" {
			t.Errorf("redirects=%v", rec.redirects)
		}
		if len(rec.blocked) < 2 {
			t.Errorf("blocked=%v", rec.blocked)
		}
		rec.mu.Unlock()
	}
}

func TestPathRulesApplyInsideTLS(t *testing.T) {
	rec, c, base := setup(t, true, GateConfig{}, "127.0.0.1")
	u, _ := url.Parse(base)
	port := u.Port()
	r1, _ := scope.ParseRule("https://in.test:"+port+"/app", false)
	r2, _ := scope.ParseRule("https://in.test:"+port+"/app/admin", true)
	r3, _ := scope.ParseRule("127.0.0.1", false)
	g, err := NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy([]scope.Rule{r1, r2, r3})},
		Resolve: map[string]string{"in.test": "127.0.0.1"}, RatePerHost: 1000, RateTotal: 1000, MaxRequestsPerHost: 10})
	if err != nil {
		t.Fatal(err)
	}
	p, err := g.Start(t.Context(), rec.hooks())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pu, _ := url.Parse(p.URL())
	c.Transport = &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	for path, ok := range map[string]bool{"/app/x": true, "/": false, "/app/%61dmin": false, "/app/Admin/x": false} {
		resp, err := c.Get(base + path)
		if err == nil {
			resp.Body.Close()
		}
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", path, err, ok)
		}
	}
}

func TestReservedAddressNeedsCIDRRule(t *testing.T) {
	rec, c, base := setup(t, false, GateConfig{}, "in.test")
	if resp, err := c.Get(base + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("connected to loopback without authorization")
	}
	rec.lock(t)
	if len(rec.hits) != 0 || len(rec.blocked) == 0 || !strings.HasPrefix(rec.blocked[0], BlockAddress) {
		t.Fatalf("hits=%v blocked=%v", rec.hits, rec.blocked)
	}
}

func TestHostHeaderMustMatchTunnel(t *testing.T) {
	rec, c, base := setup(t, true, GateConfig{}, "in.test", "127.0.0.1")
	req, _ := http.NewRequest("GET", base+"/", nil)
	req.Host = "out.test"
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("mismatched Host header was forwarded")
	}
	rec.lock(t)
	if len(rec.hits) != 0 {
		t.Fatalf("hits=%v", rec.hits)
	}
}

func TestBudgetAndRate(t *testing.T) {
	rec, c, base := setup(t, false, GateConfig{RatePerHost: 20, RateTotal: 1000, MaxRequestsPerHost: 8}, "in.test", "127.0.0.1")
	start := time.Now()
	ok := 0
	for range 12 {
		if resp, err := c.Get(base + "/"); err == nil {
			resp.Body.Close()
			ok++
		}
	}
	rec.lock(t)
	if ok != 8 || len(rec.hits) != 8 {
		t.Errorf("%d requests succeeded, %d arrived, want 8", ok, len(rec.hits))
	}
	// Burst of 4, then 4 more at 20 per second.
	if d := time.Since(start); d < 180*time.Millisecond {
		t.Errorf("8 requests took %v, rate limit not applied", d)
	}
}

// Paths that a crawler makes up in a loop cost neither a request nor budget.
func TestLoopsAreBlocked(t *testing.T) {
	for path, want := range map[string]bool{
		"/image/image/image/image": true, "/a/image/image/image/image/x.js": true, "/a/b/a/b/a/b/a/b": true, "/a/b/c/a/b/c/a/b/c/a/b/c": true,
		"/image/image/image": false, "/a/b/a/b/a/b": false, "/1/1/1/1/1": false, "/////": false, "/": false, "/a/b/c/d/a/b/c/d/a/b/c/d/a/b/c/d": false, "/2026/12/12/12/12": false,
	} {
		if got := repeats(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
	rec, c, base := setup(t, false, GateConfig{MaxRequestsPerHost: 1}, "in.test", "127.0.0.1")
	for _, path := range []string{"/a/a/a/a/a", "/a/a"} {
		if resp, err := c.Get(base + path); err == nil {
			resp.Body.Close()
		}
	}
	rec.lock(t)
	if len(rec.hits) != 1 || !strings.HasSuffix(strings.TrimSpace(rec.hits[0]), "/a/a") || !slices.Equal(rec.blocked, []string{BlockLoop + " " + base + "/a/a/a/a/a"}) {
		t.Errorf("requests %q, blocked %q", rec.hits, rec.blocked)
	}
}

// Crawlers press the buttons of some pages. ORCA must not pass that on unless
// the program allows it.
func TestWritesAreRefused(t *testing.T) {
	all := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "PROPFIND", "post"}
	for _, secure := range []bool{false, true} {
		for allow, want := range map[bool][]string{false: all[:3], true: all} {
			rec, c, base := setup(t, secure, GateConfig{AllowWrites: allow}, "in.test", "127.0.0.1")
			for _, m := range all {
				req, err := http.NewRequest(m, base+"/"+m, strings.NewReader("a=1"))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := c.Do(req)
				if err == nil {
					resp.Body.Close()
				}
				if passed := err == nil && resp.StatusCode == http.StatusOK; passed != slices.Contains(want, m) {
					t.Errorf("%s, writes allowed %v: %v %v", m, allow, resp, err)
				}
			}
			rec.lock(t)
			if len(rec.hits) != len(want) || len(rec.observed) != len(want) {
				t.Errorf("writes allowed %v: %d requests reached the server, want %d: %q", allow, len(rec.hits), len(want), rec.hits)
			}
			for _, m := range all {
				if got := slices.Contains(rec.blocked, BlockWrite+" "+base+"/"+m); got == slices.Contains(want, m) {
					t.Errorf("%s, writes allowed %v: blocked %v", m, allow, got)
				}
			}
		}
	}
	// The scope comes first, so that such an address is recorded as out of scope.
	rec, c, base := setup(t, false, GateConfig{}, "in.test", "127.0.0.1")
	out := strings.Replace(base, "in.test", "out.test", 1) + "/x"
	if resp, err := c.Post(out, "text/plain", nil); err == nil {
		resp.Body.Close()
	}
	rec.lock(t)
	if !slices.Equal(rec.blocked, []string{BlockScope + " " + out}) || len(rec.hits) != 0 {
		t.Errorf("blocked %q, requests %q", rec.blocked, rec.hits)
	}
}

func TestProbeTellsMissingHostsFromSilentOnes(t *testing.T) {
	r, err := scope.ParseRule("in.test", false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGate(GateConfig{Policies: []*scope.Policy{scope.NewPolicy([]scope.Rule{r})}, RatePerHost: 1000, RateTotal: 1000, MaxRequestsPerHost: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for _, c := range []struct {
		name string
		ips  []netip.Addr
		err  error
		gone bool
	}{
		{"unknown name", nil, &net.DNSError{Err: "no such host", Name: "in.test", IsNotFound: true}, true},
		{"private address", []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, true},
		{"resolver trouble", nil, &net.DNSError{Err: "server misbehaving", Name: "in.test", IsTemporary: true}, false},
	} {
		g.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return c.ips, c.err }
		if _, err := g.Probe(t.Context(), "in.test", Hooks{}); err == nil || errors.Is(err, ErrNoAddress) != c.gone {
			t.Errorf("%s: %v", c.name, err)
		}
		if g.Resolves(t.Context(), "in.test") == c.gone {
			t.Errorf("%s: Resolves says %v", c.name, !c.gone)
		}
	}
}
