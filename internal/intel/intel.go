// Package intel puts together what a run knows about each endpoint: the URLs
// that lead to it, what it answered, what code says about it and which patterns
// it matches. From that it derives a score that says what to look at first.
package intel

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/mine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Endpoint is an address without its query, with everything known about it.
type Endpoint struct {
	Key              string   // the address
	URL              urlx.URL // the first of its variants
	RegisteredDomain string
	Groups           analyze.GroupSet
	Hits             []Hit
	Params           []string // of its variants and of the code that names it
	Statuses         []int
	Methods          []string // that a crawler used
	NamedMethods     []string // that code uses
	Sources          []string
	Variants         int // different queries
	FirstSeen        time.Time
	LastSeen         time.Time
	Title            string
	Scripts          []string                   // hashes of its successful answers, if it is a script
	Read             [model.ContentRead + 1]int // responses by how much of them was read
	// Reported is false for a page that a crawler opened without saying so.
	Reported bool
	// New is set when the program has earlier runs and none of them saw the
	// endpoint.
	New bool
	// SameAs is how many endpoints of the host give the same successful answer
	// as this one, when many do.
	SameAs int

	Score   int
	Factors []Factor
	Tags    []string

	known    time.Time // first sighting of any variant in the program
	own      []string  // sources of what ORCA itself read
	params   map[string]bool
	hitIndex map[string]bool
	distinct bool // it gave a successful answer that few endpoints share
}

// Hit is a pattern that the endpoint matches.
type Hit struct {
	analyze.Hit
	File string // in a source map
	Line int
}

// Gone reports whether every response said that the endpoint does not exist.
func (e *Endpoint) Gone() bool { return analyze.NotFound(e.Statuses) }

// Priority is that of the most important hit.
func (e *Endpoint) Priority() analyze.Priority {
	p := analyze.None
	for _, h := range e.Hits {
		p = max(p, h.Rule.PriorityFor(e.Gone()))
	}
	return p
}

// Bounds for what is kept of one endpoint.
const (
	maxParams = 500
	maxHashes = 100
)

// Reader reads the endpoints of a run.
type Reader struct {
	Store  store.Store
	Job    model.Job
	Filter Filter
	Scorer *Scorer // nil means the default weights

	matches []model.PageMatches
	routes  map[string][]model.Route
	common  map[string]int // by host and hash
	since   time.Time      // endpoints first seen later are new; zero without an earlier run
}

// Each streams a run in the order of the store. It calls url for every URL
// that the filter selects and then endpoint for the endpoint that they belong
// to. Without a filter for URLs, endpoint also gets the pages that no tool
// reported. An endpoint always describes all of its URLs, also those that the
// filter leaves out. Both functions may be nil.
func (r *Reader) Each(ctx context.Context, url func(model.URLRecord) error, endpoint func(*Endpoint) error) error {
	if err := r.load(ctx); err != nil {
		return err
	}
	f, err := r.Filter.compile()
	if err != nil {
		return err
	}
	var keep map[string]bool
	if f.byEndpoint() {
		// The score of an endpoint is known only after its last URL.
		keep = map[string]bool{}
		if err := r.scan(ctx, nil, func(e *Endpoint) error {
			if f.endpoint(e) {
				keep[e.Key] = true
			}
			return nil
		}); err != nil {
			return err
		}
	}
	listed := false // at least one URL of the current endpoint is
	return r.scan(ctx, func(u model.URLRecord, reported bool) error {
		if keep != nil && !keep[u.URL.Origin()+u.URL.Path] || !f.url(u, reported) {
			return nil
		}
		listed = true
		if url == nil || !reported {
			return nil
		}
		return url(u)
	}, func(e *Endpoint) error {
		ok := listed
		listed = false
		if !ok || endpoint == nil {
			return nil
		}
		return endpoint(e)
	})
}

// load reads what is needed for all endpoints.
func (r *Reader) load(ctx context.Context) (err error) {
	if r.Scorer == nil {
		r.Scorer = DefaultScorer()
	}
	at := store.Filter{Domain: r.Filter.Domain, Host: r.Filter.Host}
	if r.matches, err = r.Store.ContentMatches(ctx, r.Job.Seq, at); err != nil {
		return err
	}
	routes, err := r.Store.Routes(ctx, r.Job.Seq, store.Filter{})
	if err != nil {
		return err
	}
	r.routes = map[string][]model.Route{}
	for _, rt := range routes {
		if rt.Host != "" {
			r.routes[rt.Target] = append(r.routes[rt.Target], rt)
		}
	}
	common, err := r.Store.CommonAnswers(ctx, r.Job.Seq)
	if err != nil {
		return err
	}
	r.common = map[string]int{}
	for _, c := range common {
		r.common[c.Host+" "+c.Hash] = c.Endpoints
	}
	earlier, err := Earlier(ctx, r.Store, r.Job)
	if err != nil {
		return err
	}
	if earlier != nil {
		r.since = r.Job.CreatedAt
	}
	return nil
}

// Endpoints is Each for the endpoints alone, as a sequence. It ends after an
// error.
func (r *Reader) Endpoints(ctx context.Context) iter.Seq2[*Endpoint, error] {
	return func(yield func(*Endpoint, error) bool) {
		stop := errors.New("stop")
		err := r.Each(ctx, nil, func(e *Endpoint) error {
			if !yield(e, nil) {
				return stop
			}
			return nil
		})
		if err != nil && !errors.Is(err, stop) {
			yield(nil, err)
		}
	}
}

// Order compares two endpoints in the way that runs are read.
func Order(a, b *Endpoint) int {
	return cmp.Or(strings.Compare(a.RegisteredDomain, b.RegisteredDomain), strings.Compare(a.URL.Host, b.URL.Host), strings.Compare(a.Key, b.Key))
}

// Earlier returns the latest run of the same program before job that has
// results, or nil.
func Earlier(ctx context.Context, s store.Store, job model.Job) (*model.Job, error) {
	jobs, err := s.Jobs(ctx, job.Program, 1<<30)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs { // newest first
		if j.Seq < job.Seq && (j.State == model.JobCompleted || j.State == model.JobPartial) {
			return &j, nil
		}
	}
	return nil, nil
}

// scan calls url for every URL and page, and done for every endpoint after its
// last URL.
func (r *Reader) scan(ctx context.Context, url func(u model.URLRecord, reported bool) error, done func(*Endpoint) error) error {
	var cur *Endpoint
	flush := func() error {
		if cur == nil {
			return nil
		}
		e := cur
		cur = nil
		if err := r.finish(ctx, e); err != nil {
			return err
		}
		return done(e)
	}
	add := func(u model.URLRecord, found []model.ContentMatch, reported bool) error {
		if key := u.URL.Origin() + u.URL.Path; cur == nil || cur.Key != key {
			if err := flush(); err != nil {
				return err
			}
			cur = newEndpoint(key, u)
		}
		r.add(cur, u, found, reported)
		if url == nil {
			return nil
		}
		return url(u, reported)
	}
	// Pages with matches have the same order as URLs. Some of them are not in
	// the list of URLs, because no tool reported them.
	matches := r.matches
	page := func() error {
		p := matches[0]
		matches = matches[1:]
		return add(model.URLRecord{URL: p.URL, RegisteredDomain: p.RegisteredDomain, Observed: p.Observed}, p.Matches, false)
	}
	err := r.Store.EachURL(ctx, r.Job.Seq, store.Filter{Domain: r.Filter.Domain, Host: r.Filter.Host}, func(u model.URLRecord) error {
		for len(matches) > 0 && order(matches[0], u) < 0 {
			if err := page(); err != nil {
				return err
			}
		}
		var found []model.ContentMatch
		if len(matches) > 0 && matches[0].URL.Normalized == u.URL.Normalized {
			found = matches[0].Matches
			matches = matches[1:]
		}
		return add(u, found, true)
	})
	for err == nil && len(matches) > 0 {
		err = page()
	}
	if err != nil {
		return err
	}
	return flush()
}

// order compares a page with a URL in the way the store sorts them.
func order(p model.PageMatches, u model.URLRecord) int {
	return cmp.Or(strings.Compare(p.RegisteredDomain, u.RegisteredDomain), strings.Compare(p.URL.Host, u.URL.Host),
		strings.Compare(p.URL.Origin()+p.URL.Path, u.URL.Origin()+u.URL.Path), strings.Compare(p.URL.Normalized, u.URL.Normalized))
}

func newEndpoint(key string, u model.URLRecord) *Endpoint {
	e := &Endpoint{Key: key, URL: u.URL, RegisteredDomain: u.RegisteredDomain, params: map[string]bool{}, hitIndex: map[string]bool{}}
	groups, hits := analyze.Path(u.URL, u.RegisteredDomain)
	e.Groups = groups
	for _, h := range hits {
		e.hit(Hit{Hit: h})
	}
	return e
}

// hit keeps the first hit of every lead, so its example depends only on the
// order of the URLs.
func (e *Endpoint) hit(h Hit) {
	k := h.Rule.ID + " " + h.Key
	if !e.hitIndex[k] {
		e.hitIndex[k] = true
		e.Hits = append(e.Hits, h)
	}
}

func (r *Reader) add(e *Endpoint, u model.URLRecord, found []model.ContentMatch, reported bool) {
	e.Variants++
	e.Reported = e.Reported || reported
	for _, h := range analyze.Query(u) {
		e.hit(Hit{Hit: h})
	}
	for _, m := range found {
		if h, ok := analyze.ContentHit(u.URL, m); ok {
			e.hit(Hit{Hit: h, File: m.File, Line: m.Line})
		}
	}
	for _, o := range u.Observed {
		e.Statuses, e.Methods = insert(e.Statuses, o.Status), insert(e.Methods, o.Method)
		if o.Method != "HEAD" {
			e.Read[o.Content]++
		}
		if o.Status == 500 {
			e.hit(Hit{Hit: analyze.ServerError(u.URL)})
		}
		if e.Title == "" {
			e.Title = o.Title
		}
		if o.Status >= 200 && o.Status < 300 && o.Hash != "" {
			if u.URL.IsJavaScript() && len(e.Scripts) < maxHashes {
				e.Scripts = insert(e.Scripts, o.Hash)
			}
			if n := r.common[u.URL.Host+" "+o.Hash]; n > 0 {
				e.SameAs = max(e.SameAs, n)
			} else {
				e.distinct = true
			}
		}
	}
	e.name(u.URL.ParamNames())
	for _, t := range u.Tools {
		e.Sources = insert(e.Sources, t)
	}
	for _, p := range u.Provenance {
		if p.Tool == adapter.Builtin {
			e.own = insert(e.own, p.Source)
		}
	}
	if reported {
		if e.FirstSeen.IsZero() || u.FirstSeen.Before(e.FirstSeen) {
			e.FirstSeen = u.FirstSeen
		}
		if u.LastSeen.After(e.LastSeen) {
			e.LastSeen = u.LastSeen
		}
		if e.known.IsZero() || u.KnownSince.Before(e.known) {
			e.known = u.KnownSince
		}
	}
}

func (e *Endpoint) name(params []string) {
	for _, p := range params {
		if len(e.params) < maxParams {
			e.params[p] = true
		}
	}
}

func insert[T cmp.Ordered](list []T, v T) []T {
	i, found := slices.BinarySearch(list, v)
	if found {
		return list
	}
	return slices.Insert(list, i, v)
}

// finish adds what depends on all variants, and the score.
func (r *Reader) finish(ctx context.Context, e *Endpoint) error {
	for _, rt := range r.routes[e.Key] {
		if rt.Method != "" {
			e.NamedMethods = insert(e.NamedMethods, rt.Method)
		}
		e.name(rt.Params)
	}
	e.Params = slices.Sorted(maps.Keys(e.params))
	slices.SortFunc(e.Hits, func(a, b Hit) int { return strings.Compare(a.Rule.ID+" "+a.Key, b.Rule.ID+" "+b.Key) })
	if e.distinct {
		e.SameAs = 0
	}
	if !r.since.IsZero() && (e.known.IsZero() || !e.known.Before(r.since)) {
		// An earlier run may have seen it with another query.
		known, err := r.Store.KnownBefore(ctx, r.Job.ProgramID, e.Key, r.since)
		if err != nil {
			return err
		}
		e.New = !known
	}
	r.Scorer.score(e)
	return nil
}

// onlyInCode reports whether nothing but code and API descriptions names the
// endpoint.
func (e *Endpoint) onlyInCode() bool {
	return len(e.Sources) == 1 && e.Sources[0] == adapter.Builtin && !slices.ContainsFunc(e.own, func(s string) bool {
		return s != mine.FromScript && s != mine.FromSourceMap && s != mine.FromAPI && s != mine.FromGraphQL
	})
}

// onlyInArchives reports whether only web archives link to the endpoint.
func (e *Endpoint) onlyInArchives() bool {
	return len(e.Sources) > 0 && !slices.ContainsFunc(e.Sources, func(tool string) bool {
		a, err := adapter.Get(tool)
		return err != nil || a.Mode() != adapter.Passive
	})
}
