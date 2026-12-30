package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

const maxRelayWarnings = 10

// Relay carries a passive tool's requests to third-party archives and notes
// which of them fail, because the tools themselves do not say so. It applies
// no scope: passive tools never contact the target.
type Relay struct {
	*Proxy
	transport *http.Transport

	mu       sync.Mutex
	answered int
	warnings []string
}

// StartRelay listens on a random loopback port. getenv supplies the
// operator's own proxy settings.
func StartRelay(ctx context.Context, getenv func(string) string) (*Relay, error) {
	ca, err := newAuthority()
	if err != nil {
		return nil, err
	}
	env := func(upper, lower string) string {
		if v := getenv(upper); v != "" {
			return v
		}
		return getenv(lower)
	}
	upstream := (&httpproxy.Config{HTTPProxy: env("HTTP_PROXY", "http_proxy"), HTTPSProxy: env("HTTPS_PROXY", "https_proxy"),
		NoProxy: env("NO_PROXY", "no_proxy")}).ProxyFunc()
	r := &Relay{transport: &http.Transport{
		// Unlike URLFinder itself, this verifies the archives' certificates.
		Proxy:                 func(req *http.Request) (*url.URL, error) { return upstream(req.URL) },
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		DisableCompression:    true,
	}}
	r.Proxy, err = start(ctx, &Proxy{do: r.do, ca: ca, limit: math.MaxInt64})
	return r, err
}

func (r *Relay) do(req *http.Request, _ string) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.RequestURI, out.Close, out.Host = "", false, out.URL.Host
	stripHopHeaders(out.Header)
	host := out.URL.Hostname()
	resp, err := r.transport.RoundTrip(out)
	switch {
	case err != nil && req.Context().Err() != nil:
		return nil, err // the tool gave up or the task ended
	case err != nil:
		r.warn(host + " could not be reached")
		return nil, err
	case resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound: // 404 means "nothing archived"
		r.warn(fmt.Sprintf("%s answered HTTP %d", host, resp.StatusCode))
	default:
		r.mu.Lock()
		r.answered++
		r.mu.Unlock()
		resp.Body = &watchedBody{ReadCloser: resp.Body, failed: func() {
			if req.Context().Err() == nil {
				r.warn(host + " broke off its answer")
			}
		}}
	}
	return resp, nil
}

func (r *Relay) warn(w string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.warnings) < maxRelayWarnings && !slices.Contains(r.warnings, w) {
		r.warnings = append(r.warnings, w)
	}
}

// Outcome returns how many requests an archive answered and the sorted
// warnings. Warnings name hosts only, since URLs can hold API keys.
func (r *Relay) Outcome() (answered int, warnings []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answered, slices.Sorted(slices.Values(r.warnings))
}

// Close stops the relay.
func (r *Relay) Close() {
	r.Proxy.Close()
	r.transport.CloseIdleConnections()
}

type watchedBody struct {
	io.ReadCloser
	failed func()
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		b.failed()
	}
	return n, err
}
