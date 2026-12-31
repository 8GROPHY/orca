package proxy

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/urlx"
)

const fetchTimeout = 60 * time.Second

// Fetch opens a page for ORCA itself, under the same rules as the requests of
// the crawlers, and passes its content to hooks. It does not follow redirects.
// A page that the run has already opened is not requested again.
func (g *Gate) Fetch(ctx context.Context, rawURL string, hooks Hooks) error {
	u, err := urlx.Parse(rawURL)
	if err != nil {
		return err
	}
	if g.Opened(u) {
		return nil
	}
	hooks.Shared = nil // see Probe
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := g.Do(req, rawURL, hooks)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limit := captureLimit(req.URL)
	c := &capture{r: resp.Body, limit: limit}
	// Reading one byte more than is kept shows whether there is more.
	_, err = io.Copy(io.Discard, io.LimitReader(c, int64(limit)+1))
	if hooks.Content != nil {
		hooks.content(c, http.MethodGet, resp, rawURL)
	}
	return err
}

// Sources of host names, see Hooks.Named.
const (
	NamedByCertificate = "certificate"
	NamedByPolicy      = "content-security-policy"
)

// maxNames is how many names of one response are read.
const maxNames = 500

// reportNames passes on the hosts that a response names. Wildcards name no
// host that could be opened.
func (g *Gate) reportNames(u urlx.URL, resp *http.Response, named func(urlx.URL, string, string)) {
	tell := func(source string, names []string) {
		for _, name := range names[:min(len(names), maxNames)] {
			host, err := urlx.NormalizeHost(name)
			if err != nil || host == u.Host || !strings.Contains(host, ".") || strings.Contains(host, "*") {
				continue
			}
			g.mu.Lock()
			known := g.named[host]
			g.named[host] = true
			g.mu.Unlock()
			if !known {
				named(u, source, host)
			}
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		tell(NamedByCertificate, resp.TLS.PeerCertificates[0].DNSNames)
	}
	for _, header := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, policy := range resp.Header.Values(header) {
			tell(NamedByPolicy, policyHosts(policy))
		}
	}
}

// policyHosts returns the hosts in a Content-Security-Policy.
func policyHosts(policy string) []string {
	var out []string
	for directive := range strings.SplitSeq(policy, ";") {
		words := strings.Fields(directive)
		for _, w := range words[min(1, len(words)):] {
			if _, rest, ok := strings.Cut(w, "://"); ok {
				w = rest
			}
			w, _, _ = strings.Cut(w, "/")
			host, _, err := urlx.SplitHostPort(w)
			if err != nil || strings.ContainsAny(host, "*':,") || !strings.Contains(host, ".") || slices.Contains(out, host) {
				continue
			}
			out = append(out, host)
		}
	}
	return out
}
