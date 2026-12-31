package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Code often builds an address from a name that it gets from elsewhere, as in
// API_URL + "/users". ORCA then tries the value that another script of the site
// gives the name, or else the site itself. Only an address that answers
// differently from one that cannot exist becomes a result.

// guess is where an address was read that is tried.
type guess struct {
	source string
	page   urlx.URL
}

// guesses returns the addresses to try, in a fixed order.
func (x *execution) guesses(ctx context.Context) (order []string, from map[string]guess, err error) {
	routes, err := x.Store.Routes(ctx, x.job.Seq, store.Filter{})
	if err != nil {
		return nil, nil, err
	}
	from = map[string]guess{}
	for _, r := range routes {
		name, path, ok := strings.Cut(strings.TrimPrefix(r.Target, "{"), "}")
		if r.Host != "" || r.Method != "" && r.Method != http.MethodGet || !ok || !strings.HasPrefix(r.Target, "{") ||
			!strings.HasPrefix(path, "/") || strings.Contains(path, "{") {
			continue
		}
		page, err := urlx.Parse(r.Page)
		if err != nil {
			return nil, nil, fmt.Errorf("stored URL is corrupt: %w", err)
		}
		site := x.pages.site(page)
		start, known := x.pages.base(site, name)
		if !known || !strings.Contains(start, "://") {
			start = site + start // a path on the site, or nothing
		}
		u, err := urlx.Parse(strings.TrimSuffix(start, "/") + path)
		if err != nil || !harmless(u) {
			continue
		}
		if _, ok := from[u.Normalized]; !ok {
			from[u.Normalized] = guess{r.Source, page}
			order = append(order, u.Normalized)
		}
	}
	return order, from, nil
}

// tryGuesses schedules the addresses whose start the code does not show.
func (x *execution) tryGuesses(ctx context.Context) (bool, error) {
	if x.profile.ProbeURLs == 0 {
		return false, nil
	}
	used, err := x.Store.CountFollowed(ctx, x.job.Seq, model.PurposeProbe)
	if err != nil {
		return false, err
	}
	urls, _, err := x.guesses(ctx)
	if err != nil {
		return false, err
	}
	tasks, err := x.Store.Tasks(ctx, x.job.Seq)
	if err != nil {
		return false, err
	}
	planned := map[string]bool{}
	for _, t := range tasks {
		for _, u := range t.URLs {
			planned[u] = true
		}
	}
	var fresh []string
	for _, raw := range urls {
		if u, err := urlx.Parse(raw); err == nil && !planned[raw] && !x.gate.Opened(u) {
			fresh = append(fresh, raw)
		}
	}
	return x.addOwnTasks(ctx, fresh, model.PurposeGuess, x.profile.ProbeURLs-used)
}

// guesser returns a function that opens an address and records it only if it
// exists.
func (x *execution) guesser(ctx context.Context, s *sink) (func(context.Context, string) error, error) {
	_, from, err := x.guesses(ctx)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	missing := map[string]string{} // the answer to an address that cannot exist, by folder
	return func(ctx context.Context, raw string) error {
		g, ok := from[raw]
		if !ok {
			return nil // the code that named it was read by another process
		}
		got, err := x.try(ctx, raw, s)
		if err != nil || got.seen.Status == 0 || got.seen.Status == http.StatusNotFound || got.seen.Status == http.StatusGone {
			return err
		}
		folder := raw[:strings.LastIndexByte(raw, '/')+1]
		mu.Lock()
		defer mu.Unlock()
		none, ok := missing[folder]
		if !ok {
			other, err := x.try(ctx, folder+strings.ToLower(rand.Text()[:12]), s)
			if err != nil {
				return err
			}
			none = other.kind()
			missing[folder] = none
		}
		if got.kind() == none {
			return nil
		}
		s.mu.Lock()
		s.own(got.seen.URL, g.source, g.page)
		s.mu.Unlock()
		h := s.hooks()
		h.Observe(got.seen)
		if got.to.Host != "" {
			h.Redirect(got.seen.URL, got.to)
		}
		if got.content.URL.Host != "" {
			h.Content(got.content)
		}
		return nil
	}, nil
}

// answer is what came back from an address.
type answer struct {
	seen    model.Observation
	to      urlx.URL // of a redirect
	content proxy.Content
}

// try opens an address and keeps the answer to itself.
func (x *execution) try(ctx context.Context, raw string, s *sink) (a answer, err error) {
	h := s.hooks()
	h.Named, h.Repeated = nil, nil
	h.Observe = func(o model.Observation) {
		a.seen = o
		s.mu.Lock()
		s.observed++ // the host answers
		s.mu.Unlock()
	}
	h.Redirect = func(_, to urlx.URL) { a.to = to }
	h.Content = func(c proxy.Content) {
		c.Body = bytes.Clone(c.Body)
		a.content = c
	}
	err = x.gate.Fetch(ctx, raw, h)
	return a, err
}

// kind is the same for answers that differ only in the address that was asked
// for and in what changes every time.
func (a answer) kind() string {
	path := a.seen.URL.Path
	last := path[strings.LastIndexByte(path, '/')+1:]
	c := a.content
	text, _ := analyze.Text(c.Body, c.Header.Get("Content-Type"), c.Header.Get("Content-Encoding"), c.Truncated, maxText)
	strip := func(b []byte) []byte {
		b = bytes.ReplaceAll(b, []byte(path), nil)
		if len(last) > 3 {
			b = bytes.ReplaceAll(b, []byte(last), nil)
		}
		return volatile.ReplaceAll(b, nil)
	}
	return fmt.Sprintf("%d %s %x", a.seen.Status, strip([]byte(a.to.Normalized)), sha256.Sum256(strip(text)))
}
