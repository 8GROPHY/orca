// Package proxy enforces scope on the network. External crawlers are pointed
// at a loopback Proxy, and every request they make passes through a Gate that
// checks scope, destination address, rate and budget before connecting.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/maphash"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/time/rate"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Reasons a request was refused.
const (
	BlockScope     = "out_of_scope"
	BlockAddress   = "reserved_address"
	BlockBudget    = "host_budget"
	BlockWebSocket = "websocket"
	BlockMalformed = "malformed"
	BlockLoop      = "loop"
	BlockWrite     = "write_method"
)

// BlockedError reports a refused request.
type BlockedError struct{ Kind, Detail string }

func (e *BlockedError) Error() string { return "blocked (" + e.Kind + "): " + e.Detail }

// ErrNoAddress means a host cannot be crawled at all: its name does not exist,
// or its addresses are reserved and the scope does not authorize them.
var ErrNoAddress = errors.New("no usable address")

// GateConfig configures a Gate.
type GateConfig struct {
	Policies           []*scope.Policy // every policy must allow a request
	Resolve            map[string]string
	Headers            http.Header
	RatePerHost        float64
	RateTotal          float64
	MaxRequestsPerHost int
	// AllowWrites lets requests pass whose method can change data on the
	// server. Crawlers send some without being asked, see readOnly.
	AllowWrites bool
}

// Gate is shared by all tasks of a run, so limits hold across tools.
type Gate struct {
	cfg       GateConfig
	total     *rate.Limiter
	transport *http.Transport
	ca        *authority
	lookup    func(ctx context.Context, network, host string) ([]netip.Addr, error)

	mu     sync.Mutex
	hosts  map[string]*hostState
	seed   maphash.Seed
	opened map[uint64]struct{} // hashes of URLs that were answered
	named  map[string]bool     // hosts that Hooks.Named was told about

	shared *sharedPages
}

type hostState struct {
	limiter *rate.Limiter
	used    int64
}

// NewGate builds a Gate.
func NewGate(cfg GateConfig) (*Gate, error) {
	ca, err := newAuthority()
	if err != nil {
		return nil, err
	}
	g := &Gate{cfg: cfg, ca: ca, hosts: map[string]*hostState{}, seed: maphash.MakeSeed(), opened: map[uint64]struct{}{}, named: map[string]bool{}, total: newLimiter(cfg.RateTotal),
		lookup: net.DefaultResolver.LookupNetIP, shared: newSharedPages()}
	g.transport = &http.Transport{
		Proxy:       nil,
		DialContext: g.dial,
		// Reconnaissance must reach hosts with broken certificates, and the
		// crawlers themselves do not verify them either.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   8,
		DisableCompression:    true, // pass bodies through unchanged
	}
	return g, nil
}

// readOnly reports whether a method only reads, by its definition in HTTP.
// Katana sends POST, PUT and PATCH to the addresses in hx-post, hx-put and
// hx-patch attributes, which presses the buttons of a page that uses htmx. A
// page that runs in a browser can send anything.
func readOnly(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func newLimiter(perSecond float64) *rate.Limiter {
	return rate.NewLimiter(rate.Limit(perSecond), max(1, int(perSecond/5)))
}

// CertPEM returns the certificate tools must trust.
func (g *Gate) CertPEM() []byte { return g.ca.pem }

// Close releases idle connections and the pages that the crawlers shared. No
// proxy of the gate may be open anymore.
func (g *Gate) Close() error {
	g.transport.CloseIdleConnections()
	return g.shared.close()
}

// Check applies every policy to a URL.
func (g *Gate) Check(u urlx.URL) scope.Decision {
	d := scope.Decision{Reason: "no scope policy"}
	for _, p := range g.cfg.Policies {
		if d = p.CheckURL(u); !d.Allowed {
			return d
		}
	}
	return d
}

// host returns the state of a host. The caller holds g.mu.
func (g *Gate) host(name string) *hostState {
	h := g.hosts[name]
	if h == nil {
		h = &hostState{limiter: newLimiter(g.cfg.RatePerHost)}
		g.hosts[name] = h
	}
	return h
}

// Used counts requests from before the gate existed against a host's budget.
func (g *Gate) Used(host string, requests int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.host(host).used += requests
}

// reserve counts a request against the host's budget.
func (g *Gate) reserve(host string) (*rate.Limiter, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.host(host)
	if h.used >= int64(g.cfg.MaxRequestsPerHost) {
		return nil, false
	}
	h.used++
	return h.limiter, true
}

func (g *Gate) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if fixed, ok := g.cfg.Resolve[strings.ToLower(host)]; ok {
		host = fixed
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = g.lookup(ctx, "ip", host); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	var errs []error
	for _, ip := range ips {
		if dec := g.checkAddr(ip); !dec.Allowed {
			errs = append(errs, &BlockedError{BlockAddress, fmt.Sprintf("%s: %s", ip.Unmap(), dec.Reason)})
			continue
		}
		// Connect to the checked address, never to the name again.
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return nil, errors.Join(errs...)
}

// Resolves reports whether a host has an address that may be contacted. When
// the DNS gives no clear answer, it says yes.
func (g *Gate) Resolves(ctx context.Context, host string) bool {
	if fixed, ok := g.cfg.Resolve[host]; ok {
		host = fixed
	}
	ip, err := netip.ParseAddr(host)
	ips := []netip.Addr{ip}
	if err != nil {
		if ips, err = g.lookup(ctx, "ip", host); err != nil {
			var dns *net.DNSError
			return !errors.As(err, &dns) || !dns.IsNotFound
		}
	}
	return slices.ContainsFunc(ips, func(ip netip.Addr) bool { return g.checkAddr(ip).Allowed })
}

func (g *Gate) checkAddr(ip netip.Addr) scope.Decision {
	d := scope.Decision{Reason: "no scope policy"}
	for _, p := range g.cfg.Policies {
		if d = p.CheckAddr(ip); !d.Allowed {
			return d
		}
	}
	return d
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// Hooks receive what happened to a request. They must be safe for concurrent
// use and may be nil.
type Hooks struct {
	Request  func()
	Observe  func(model.Observation)
	Redirect func(from, to urlx.URL)
	Blocked  func(kind, rawURL, detail string)
	// Named receives each host once that a response names in its certificate or
	// its Content-Security-Policy, with the source of the name.
	Named func(from urlx.URL, source, host string)
	// Content, when not nil, receives a copy of every body that a tool reads
	// through the proxy, once the tool has it. It causes no extra request.
	Content func(Content)
	// Repeated, when not nil, says whether a tool has already read the content of
	// an HTML page under enough other addresses. The tool then gets the page
	// without its body. Many apps answer every address with the same page, and
	// a crawler that follows its relative links never ends.
	Repeated func(Content) bool
	// OnlyNew, when not nil, answers requests for pages the run has already
	// opened with an empty 204, except for the listed URLs. Such answers do not
	// come from the target and are never observed or counted.
	OnlyNew map[string]bool
	// Shared, when not nil, allows an answer that another crawler of the run
	// received a moment ago, and is called for each. It is not a request: it
	// counts neither for the rate nor for the budget, and Observe, Named and
	// Content already had it.
	Shared func()
}

// Content is the body of one response as the target sent it.
type Content struct {
	URL       urlx.URL
	Method    string
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool // Body stops before the end
}

// Opened reports whether the run has opened a page.
func (g *Gate) Opened(u urlx.URL) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.opened[maphash.String(g.seed, u.Normalized)]
	return ok
}

func (g *Gate) markOpened(u urlx.URL) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.opened[maphash.String(g.seed, u.Normalized)] = struct{}{}
}

// Do sends one request if policy allows it. rawURL is the exact URL text that
// is checked; req.URL must have been parsed from the same text.
func (g *Gate) Do(req *http.Request, rawURL string, hooks Hooks) (*http.Response, error) {
	block := func(kind, detail string) (*http.Response, error) {
		if hooks.Blocked != nil {
			hooks.Blocked(kind, rawURL, detail)
		}
		return nil, &BlockedError{kind, detail}
	}
	u, err := urlx.Parse(rawURL)
	if err != nil {
		return block(BlockMalformed, err.Error())
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return block(BlockMalformed, "unsupported scheme")
	}
	// The host that was checked must be the host that is contacted.
	if h, err := urlx.NormalizeHost(req.URL.Hostname()); err != nil || h != u.Host {
		return block(BlockMalformed, "ambiguous host")
	}
	if d := g.Check(u); !d.Allowed {
		return block(BlockScope, d.Reason)
	}
	if req.Header.Get("Upgrade") != "" {
		return block(BlockWebSocket, "protocol upgrades are not supported")
	}
	if !g.cfg.AllowWrites && !readOnly(req.Method) {
		return block(BlockWrite, req.Method)
	}
	if hooks.OnlyNew != nil && !hooks.OnlyNew[u.Normalized] && g.Opened(u) {
		return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	}
	if repeats(u.Path) {
		return block(BlockLoop, "the path repeats itself")
	}
	var load *loading
	if hooks.Shared != nil && shareable(req) {
		var known *http.Response
		if known, load, err = g.shared.find(u, req); err != nil {
			return nil, err
		}
		if known != nil {
			hooks.Shared()
			hooks.redirect(u, req.URL, known)
			return known, nil
		}
	}
	resp, err := g.send(req, u, hooks, load, block)
	if load == nil {
		return resp, err
	}
	if err != nil || !lasting(resp) {
		g.shared.finish(u, load, nil, nil)
		return resp, err
	}
	head := newSharedHead(u, req, resp)
	resp.Body = &loadingBody{ReadCloser: resp.Body, end: func(body []byte, complete bool) {
		if !complete {
			g.shared.finish(u, load, nil, nil)
			return
		}
		g.shared.finish(u, load, &head, body)
	}}
	return resp, nil
}

// send asks the target for a page that Do has allowed.
func (g *Gate) send(req *http.Request, u urlx.URL, hooks Hooks, load *loading, block func(kind, detail string) (*http.Response, error)) (*http.Response, error) {
	limiter, ok := g.reserve(u.Host)
	if !ok {
		return block(BlockBudget, fmt.Sprintf("%d requests already sent to %s", g.cfg.MaxRequestsPerHost, u.Host))
	}
	if err := limiter.Wait(req.Context()); err != nil {
		return nil, err
	}
	if err := g.total.Wait(req.Context()); err != nil {
		return nil, err
	}

	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Close = false
	out.URL.Host = u.HostPort()
	out.Host = u.HostPort()
	stripHopHeaders(out.Header)
	for name, vs := range g.cfg.Headers {
		out.Header[name] = vs
	}
	if hooks.Request != nil {
		hooks.Request()
	}
	if load != nil {
		close(load.sent)
	}
	resp, err := g.transport.RoundTrip(out)
	if err != nil {
		var be *BlockedError
		if errors.As(err, &be) {
			return block(be.Kind, be.Detail)
		}
		return nil, err
	}
	g.markOpened(u)
	if hooks.Named != nil {
		g.reportNames(u, resp, hooks.Named)
	}
	if hooks.Observe != nil {
		ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
		hooks.Observe(model.Observation{URL: u, Method: req.Method, Status: resp.StatusCode, ContentType: strings.ToLower(strings.TrimSpace(ct))})
	}
	hooks.redirect(u, out.URL, resp)
	return resp, nil
}

// redirect reports where an answer points to.
func (h Hooks) redirect(from urlx.URL, base *url.URL, resp *http.Response) {
	if h.Redirect == nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return
	}
	if to, ok := redirectTarget(base, resp.Header.Get("Location")); ok {
		h.Redirect(from, to)
	}
}

// repeats reports whether a path contains the same one to three segments four
// times in a row, as the paths do that a crawler makes up in a loop.
func repeats(path string) bool {
	segs := strings.Split(path, "/")
	for size := 1; size <= 3; size++ {
		same := 0 // segments that equal the one a period before
		for i := size; i < len(segs); i++ {
			if segs[i] != segs[i-size] || !strings.ContainsFunc(segs[i], unicode.IsLetter) {
				same = 0
			} else if same++; same == 3*size {
				return true
			}
		}
	}
	return false
}

func redirectTarget(base *url.URL, location string) (urlx.URL, bool) {
	if location == "" {
		return urlx.URL{}, false
	}
	ref, err := base.Parse(location)
	if err != nil {
		return urlx.URL{}, false
	}
	to, err := urlx.Parse(ref.String())
	return to, err == nil
}

// userAgent is what ORCA's own requests say. A program can set another one with
// its headers.
const userAgent = "Mozilla/5.0 (compatible; ORCA)"

// Probe finds the scheme a host answers on, preferring https. It returns
// ErrNoAddress when trying again cannot help.
func (g *Gate) Probe(ctx context.Context, host string, hooks Hooks) (string, error) {
	hooks.Shared = nil // crawlers do not call themselves ORCA, and may get another page
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var errs []error
	for _, scheme := range []string{"https", "http"} {
		raw := scheme + "://" + host + "/"
		pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, raw, nil)
		if err != nil {
			cancel()
			return "", err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := g.Do(req, raw, hooks)
		if err == nil {
			err = resp.Body.Close()
			cancel()
			return raw, err
		}
		cancel()
		var dns *net.DNSError
		var blocked *BlockedError
		switch {
		case errors.As(err, &dns) && dns.IsNotFound:
			return "", fmt.Errorf("%w: the name does not resolve", ErrNoAddress)
		case errors.As(err, &blocked) && blocked.Kind == BlockAddress:
			return "", fmt.Errorf("%w: %s", ErrNoAddress, blocked.Detail)
		}
		errs = append(errs, err)
	}
	return "", fmt.Errorf("https: %w; http: %w", errs[0], errs[1])
}
