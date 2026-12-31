package intel

import (
	"context"
	"runtime"
	"sync"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
)

// page is a URL of the run, or a page with matches that no tool reported.
type page struct {
	url      model.URLRecord
	found    []model.ContentMatch
	reported bool

	// What follows depends on nothing but the page, so several goroutines work
	// it out at the same time.
	key      string    // the address of its endpoint
	first    *Endpoint // if it is the first of an endpoint, or of a batch
	hits     []Hit
	params   []string
	listed   bool // the filter selects it
	prepared any
}

// batch is a part of the run in the order of the store.
type batch struct {
	pages []page
	err   error
	ready chan struct{} // closed when all pages are worked out
}

// A run is read in small batches, and only a few of them are in memory. More
// goroutines would wait for the database.
const (
	batchSize  = 64
	maxWorkers = 8
)

// scan reads the run. It calls look for every page, from several goroutines,
// and then url for every page and done for every endpoint after its last page,
// both in the order of the store and one after the other. look and url may be
// nil.
func (r *Reader) scan(ctx context.Context, look func(*page), url func(*page) error, done func(*Endpoint) error) error {
	ctx, cancel := context.WithCancel(ctx)
	workers := min(runtime.GOMAXPROCS(0), maxWorkers)
	todo, inOrder := make(chan *batch), make(chan *batch, 2*workers)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var readErr error
	wg.Go(func() {
		defer close(inOrder)
		defer close(todo)
		readErr = r.read(ctx, func(b *batch) error {
			for _, c := range []chan *batch{inOrder, todo} {
				select {
				case c <- b:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
	})
	for range workers {
		wg.Go(func() {
			for b := range todo {
				b.err = r.workOut(ctx, b.pages, look)
				close(b.ready)
			}
		})
	}

	var cur *Endpoint
	flush := func() error {
		if cur == nil {
			return nil
		}
		e := cur
		cur = nil
		r.finish(e)
		return done(e)
	}
	for b := range inOrder {
		select {
		case <-b.ready:
		case <-ctx.Done():
			return ctx.Err()
		}
		if b.err != nil {
			return b.err
		}
		for i := range b.pages {
			p := &b.pages[i]
			if cur == nil || cur.Key != p.key {
				if err := flush(); err != nil {
					return err
				}
				cur = p.first
			}
			r.add(cur, p)
			if url != nil {
				if err := url(p); err != nil {
					return err
				}
			}
		}
	}
	if readErr != nil {
		return readErr
	}
	return flush()
}

// read sends the URLs of the run and the pages with matches in batches.
func (r *Reader) read(ctx context.Context, send func(*batch) error) error {
	var b *batch
	add := func(p page) error {
		if b == nil {
			b = &batch{pages: make([]page, 0, batchSize), ready: make(chan struct{})}
		}
		if b.pages = append(b.pages, p); len(b.pages) < batchSize {
			return nil
		}
		full := b
		b = nil
		return send(full)
	}
	// Pages with matches have the same order as URLs. Some of them are not in
	// the list of URLs, because no tool reported them.
	matches := r.matches
	next := func() error {
		m := matches[0]
		matches = matches[1:]
		return add(page{url: model.URLRecord{URL: m.URL, RegisteredDomain: m.RegisteredDomain, Observed: m.Observed}, found: m.Matches})
	}
	err := r.Store.EachURL(ctx, r.Job.Seq, store.Filter{Domain: r.Filter.Domain, Host: r.Filter.Host}, func(u model.URLRecord) error {
		for len(matches) > 0 && order(matches[0], u) < 0 {
			if err := next(); err != nil {
				return err
			}
		}
		p := page{url: u, reported: true}
		if len(matches) > 0 && matches[0].URL.Normalized == u.URL.Normalized {
			p.found = matches[0].Matches
			matches = matches[1:]
		}
		return add(p)
	})
	for err == nil && len(matches) > 0 {
		err = next()
	}
	if err != nil || b == nil {
		return err
	}
	return send(b)
}

// workOut does the part of the work that needs no other page.
func (r *Reader) workOut(ctx context.Context, pages []page, look func(*page)) (err error) {
	for i := range pages {
		p := &pages[i]
		u := p.url
		p.key = u.URL.Origin() + u.URL.Path
		if i == 0 || pages[i-1].key != p.key {
			if p.first, err = r.newEndpoint(ctx, p); err != nil {
				return err
			}
		}
		for _, h := range analyze.Query(u) {
			p.hits = append(p.hits, Hit{Hit: h})
		}
		for _, m := range p.found {
			if h, ok := analyze.ContentHit(u.URL, m); ok {
				p.hits = append(p.hits, Hit{Hit: h, File: m.File, Line: m.Line})
			}
		}
		for _, o := range u.Observed {
			if o.Status == 500 {
				p.hits = append(p.hits, Hit{Hit: analyze.ServerError(u.URL)})
				break
			}
		}
		p.params = u.URL.ParamNames()
		if look != nil {
			look(p)
		}
	}
	return nil
}
