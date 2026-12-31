package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/urlx"
)

// maxBody bounds one response. GoSpider reads bodies without any limit.
const maxBody = 16 << 20

// Proxy is a loopback forward proxy serving one task.
type Proxy struct {
	do     func(req *http.Request, rawURL string) (*http.Response, error)
	ca     *authority
	limit  int64 // response bytes
	hooks  Hooks
	ln     net.Listener
	srv    *http.Server
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{} // hijacked tunnels
	wg     sync.WaitGroup
}

var quiet = log.New(io.Discard, "", 0)

// Start listens on a random loopback port.
func (g *Gate) Start(ctx context.Context, hooks Hooks) (*Proxy, error) {
	do := func(r *http.Request, raw string) (*http.Response, error) { return g.Do(r, raw, hooks) }
	return start(ctx, &Proxy{do: do, ca: g.ca, limit: maxBody, hooks: hooks})
}

func start(ctx context.Context, p *Proxy) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p.ln, p.conns = ln, map[net.Conn]struct{}{}
	p.ctx, p.cancel = context.WithCancel(ctx)
	p.srv = &http.Server{Handler: http.HandlerFunc(p.serve), ErrorLog: quiet, ReadHeaderTimeout: 30 * time.Second,
		BaseContext: func(net.Listener) context.Context { return p.ctx }}
	p.wg.Go(func() { _ = p.srv.Serve(ln) }) // always returns ErrServerClosed after Close
	return p, nil
}

// URL returns the proxy address.
func (p *Proxy) URL() string { return "http://" + p.ln.Addr().String() }

// Close drops every connection and waits until no hook can run anymore.
func (p *Proxy) Close() {
	p.cancel()
	_ = p.srv.Close() // only fails if the listener is already closed
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	if !p.enter() {
		panic(http.ErrAbortHandler)
	}
	defer p.wg.Done()
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if !strings.Contains(r.RequestURI, "://") {
		http.Error(w, "this is a forward proxy", http.StatusBadRequest)
		return
	}
	p.forward(w, r, r.RequestURI)
}

func (p *Proxy) enter() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.wg.Add(1)
	return true
}

func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	host, _, err := urlx.SplitHostPort(r.RequestURI)
	if err == nil {
		host, err = urlx.NormalizeHost(host)
	}
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	authority := r.RequestURI
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.conns[conn] = struct{}{}
	p.mu.Unlock()
	defer func() {
		_ = conn.Close()
		p.mu.Lock()
		delete(p.conns, conn)
		p.mu.Unlock()
	}()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tc := tls.Server(&bufferedConn{conn, rw.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS10,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.ca.leaf(host)
		},
	})
	ln := &singleListener{conn: tc, done: make(chan struct{})}
	srv := &http.Server{
		ErrorLog: quiet, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		BaseContext: func(net.Listener) context.Context { return p.ctx },
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				ln.stop()
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := "https://" + authority + r.RequestURI
			if !strings.HasPrefix(r.RequestURI, "/") || !sameAuthority(r.Host, authority) {
				// A Host header that differs from the tunnel could reach an
				// out-of-scope virtual host.
				if p.hooks.Blocked != nil {
					p.hooks.Blocked(BlockMalformed, raw, "Host header does not match the tunnel")
				}
				panic(http.ErrAbortHandler)
			}
			r.URL.Scheme, r.URL.Host = "https", authority
			p.forward(w, r, raw)
		}),
	}
	_ = srv.Serve(ln) // returns when the single connection ends
}

func sameAuthority(a, b string) bool {
	ua, errA := urlx.Parse("https://" + a)
	ub, errB := urlx.Parse("https://" + b)
	return errA == nil && errB == nil && ua.Host == ub.Host && ua.Port == ub.Port
}

// forward relays one request. Refused and failed requests end in a dropped
// connection, so tools never mistake an ORCA response for the target's.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, raw string) {
	if r.URL.User != nil {
		// Go clients move credentials to a header; do not forward them in a URL.
		r.URL.User = (*url.Userinfo)(nil)
	}
	resp, err := p.do(r, raw)
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)
	if resp.ContentLength > p.limit && r.Method != http.MethodHead {
		resp.Header.Del("Content-Length") // truncated below
	}
	header, body, captured := resp.Header, io.LimitReader(resp.Body, p.limit), (*capture)(nil)
	_, known := resp.Body.(sharedBody)
	if p.hooks.Content != nil && r.Method != http.MethodHead {
		captured = &capture{r: body, limit: captureLimit(r.URL)}
		body = captured
		defer func() {
			if l, ok := resp.Body.(*loadingBody); ok && captured.complete && !captured.dropped {
				l.share(captured.buf.Bytes())
			}
			// Also when the tool hangs up early: what it read was read.
			if !known {
				p.hooks.content(captured, r.Method, resp, raw)
			}
		}()
	}
	if captured != nil && p.hooks.Repeated != nil && r.Method == http.MethodGet && resp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
		// The decision needs the whole page.
		_, _ = io.Copy(io.Discard, io.LimitReader(captured, int64(captured.limit))) // an error comes again below
		if c, ok := captured.content(r.Method, resp, raw); ok && !c.Truncated && p.hooks.Repeated(c) {
			header, body = header.Clone(), http.NoBody
			header.Del("Content-Length")
			header.Del("Content-Encoding")
		} else {
			body = io.MultiReader(bytes.NewReader(captured.buf.Bytes()), captured)
		}
	}
	h := w.Header()
	for k, vs := range header {
		h[k] = vs
	}
	if _, ok := h["Date"]; !ok {
		h["Date"] = nil
	}
	if _, ok := h["Content-Type"]; !ok {
		h["Content-Type"] = nil // no sniffing: report what the target sent
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (h Hooks) content(c *capture, method string, resp *http.Response, raw string) {
	if out, ok := c.content(method, resp, raw); ok {
		h.Content(out)
	}
}

func (c *capture) content(method string, resp *http.Response, raw string) (Content, bool) {
	u, err := urlx.Parse(raw) // the gate parsed the same text before
	return Content{URL: u, Method: method, Status: resp.StatusCode, Header: resp.Header, Body: c.buf.Bytes(), Truncated: !c.complete || c.dropped}, err == nil
}

// Bounds of the memory used to keep a copy of one response. Source maps hold
// all sources of an app in one file.
const (
	maxCapture    = 4 << 20
	maxCaptureMap = 16 << 20
)

func captureLimit(u *url.URL) int {
	if strings.HasSuffix(strings.ToLower(u.Path), ".map") {
		return maxCaptureMap
	}
	return maxCapture
}

// capture keeps a copy of the first bytes that are read.
type capture struct {
	r                 io.Reader
	limit             int
	buf               bytes.Buffer
	complete, dropped bool
}

func (c *capture) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	keep := min(n, c.limit-c.buf.Len())
	c.buf.Write(b[:keep])
	c.dropped = c.dropped || keep < n
	c.complete = errors.Is(err, io.EOF)
	return n, err
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type singleListener struct {
	mu   sync.Mutex
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *singleListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleListener) stop()          { l.once.Do(func() { close(l.done) }) }
func (l *singleListener) Close() error   { l.stop(); return nil }
func (l *singleListener) Addr() net.Addr { return &net.TCPAddr{} }
