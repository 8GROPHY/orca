package source

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/maphash"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/8GROPHY/orca/internal/model"
)

// What became of a question to a source.
const (
	StateAnswered = "answered"
	StateNothing  = "nothing" // it knows nothing about the domain
	StatePartial  = "partial" // it stopped before the end
	StateFailed   = "failed"
	StateLeftOut  = "left_out" // not asked, because it failed before in the run
)

// Limits of one question, when the configuration does not say anything else.
const (
	DefaultLimit   = 100_000
	DefaultTimeout = 10 * time.Minute
)

// atOnce bounds how many sources are asked at the same time.
const atOnce = 16

// Config describes how to ask the sources.
type Config struct {
	Keys     *Keys
	Agent    string              // User-Agent
	Getenv   func(string) string // for the proxy of the researcher's network
	Disabled []string            // names or categories
	Limit    int                 // findings per source and domain
	Timeout  time.Duration       // per source and domain
	Every    map[string]time.Duration
	Custom   []CustomSource
}

// Runner asks the sources. One Runner belongs to one run of ORCA: it keeps the
// rate limits and remembers which sources refused a key.
type Runner struct {
	cfg    Config
	all    []*Source
	client *client
	states map[string]*state
}

// New checks the configuration and returns a Runner.
func New(cfg Config) (*Runner, error) {
	if cfg.Limit <= 0 {
		cfg.Limit = DefaultLimit
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Getenv == nil {
		cfg.Getenv = func(string) string { return "" }
	}
	custom, err := customSources(cfg.Custom)
	if err != nil {
		return nil, err
	}
	r := &Runner{cfg: cfg, all: sorted(append(All(), custom...)), client: newClient(cmp.Or(cfg.Agent, "orca"), cfg.Getenv), states: map[string]*state{}}
	disabled, err := choose(r.all, cfg.Disabled)
	if err != nil {
		return nil, fmt.Errorf("sources.disabled: %w", err)
	}
	r.all = slices.DeleteFunc(r.all, func(s *Source) bool { return slices.Contains(disabled, s) })
	for _, s := range r.all {
		r.states[s.Name] = &state{limiter: rate.NewLimiter(rate.Every(max(s.Every, 100*time.Millisecond)), 1)}
	}
	for name, every := range cfg.Every {
		st := r.states[name]
		if st == nil {
			if _, err := choose(append(All(), custom...), []string{name}); err != nil {
				return nil, fmt.Errorf("sources.every: %w", err)
			}
			continue // it is disabled
		}
		st.limiter.SetLimit(rate.Every(max(every, 10*time.Millisecond)))
	}
	return r, nil
}

// Names returns the variables that hold the keys of all sources, also of the
// custom ones.
func (c Config) Names() []string {
	var out []string
	for _, s := range All() {
		for _, k := range s.Keys {
			out = append(out, k.Env)
		}
	}
	for _, s := range c.Custom {
		out = append(out, s.vars()...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Sources returns all sources that are not disabled.
func (r *Runner) Sources() []*Source { return slices.Clone(r.all) }

// Keys returns the credentials that the Runner uses.
func (r *Runner) Keys() *Keys { return r.cfg.Keys }

// Usable returns the sources that can be asked: all with their required keys,
// or those of the given names and categories. tools are the other tools of the
// run; a source that one of them asks is left to it, unless it was named.
func (r *Runner) Usable(names, tools []string) ([]*Source, error) {
	list := r.all
	if len(names) > 0 {
		var err error
		if list, err = choose(r.all, names); err != nil {
			return nil, err
		}
	}
	var out []*Source
	for _, s := range list {
		if len(s.Missing(r.cfg.Keys)) == 0 && (slices.Contains(names, s.Name) || s.Tool == "" || !slices.Contains(tools, s.Tool)) {
			out = append(out, s)
		}
	}
	return out, nil
}

// Except returns the names of all sources but the given ones, for a run with
// these tools. It leaves out what Usable would leave to one of the tools.
func (r *Runner) Except(names, tools []string) ([]string, error) {
	drop, err := choose(r.all, names)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range r.all {
		if !slices.Contains(drop, s) && (s.Tool == "" || !slices.Contains(tools, s.Tool)) {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

// Question is what to ask.
type Question struct {
	Domain     string
	Subdomains bool     // some of them may be in scope
	Names      []string // of sources or categories; empty means all
	Tools      []string // the other tools of the run, see Usable
	Timeout    time.Duration
	// InScope tells which hosts are. Of the others, only the names are kept.
	InScope func(host string) bool
}

// Ask asks all usable sources at the same time and passes on what they know,
// without duplicates of one source. A source that fails does not stop the
// others. The error is that of emit, or of ctx.
func (r *Runner) Ask(ctx context.Context, qu Question, emit func(Finding) error) ([]model.SourceStats, error) {
	use, err := r.Usable(qu.Names, qu.Tools)
	if err != nil {
		return nil, err
	}
	timeout := r.cfg.Timeout
	if qu.Timeout > 0 {
		timeout = min(timeout, qu.Timeout)
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var mu sync.Mutex
	pass := func(f Finding) {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() == nil {
			if err := emit(f); err != nil {
				stop(err)
			}
		}
	}
	t := &tally{seed: maphash.MakeSeed(), by: map[uint64]int{}}
	stats := make([]model.SourceStats, len(use))
	slots := make(chan struct{}, atOnce)
	var wg sync.WaitGroup
	for i, s := range use {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
			}
			q := &Query{Domain: qu.Domain, Subdomains: qu.Subdomains, source: s, keys: r.cfg.Keys, client: r.client, state: r.states[s.Name],
				inScope: qu.InScope, emit: pass, limit: r.cfg.Limit, count: func(what string) { t.add(what, i) }, seen: map[string]bool{}}
			stats[i] = q.ask(ctx, timeout)
		})
	}
	wg.Wait()
	for i, n := range t.only(len(use)) {
		stats[i].OnlyHere = n
	}
	return stats, context.Cause(ctx)
}

// ask runs one source and describes the outcome.
func (q *Query) ask(ctx context.Context, timeout time.Duration) model.SourceStats {
	start := time.Now()
	st := model.SourceStats{Name: q.source.Name}
	if off := q.state.closed(); off != nil {
		st.State, st.Error = StateLeftOut, q.describe(off)
		return st
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tctx, q.stop = context.WithCancelCause(tctx)
	defer q.stop(nil)
	err := q.source.run(tctx, q)
	full := errors.Is(context.Cause(tctx), errFull)
	q.mu.Lock()
	st.URLs, st.Hosts = q.urls, q.hosts
	q.mu.Unlock()
	st.Requests, st.DurationMS = q.requests.Load(), time.Since(start).Milliseconds()
	found := st.URLs+st.Hosts > 0
	var e *Error
	switch {
	case full:
		st.State, st.Error = StatePartial, fmt.Sprintf("stopped after %d findings", q.limit)
		err = nil
	case err == nil && found:
		st.State = StateAnswered
	case err == nil:
		st.State = StateNothing
	case errors.As(err, &e) && e.Kind == NotFound:
		if st.State = StateNothing; found {
			st.State = StateAnswered
		}
		err = nil
	default:
		if st.State = StateFailed; found {
			st.State = StatePartial
		}
		st.Error = q.describe(err)
		if ctx.Err() == nil && tctx.Err() != nil {
			st.Error = "time limit reached"
			err = nil // that says nothing about the service
		} else if e == nil {
			err = nil // such as errPages
		}
	}
	if ctx.Err() == nil {
		q.state.done(err)
	}
	return st
}

// describe turns an error into a text that holds no key and no address of a
// request.
func (q *Query) describe(err error) string {
	text := err.Error()
	for _, k := range q.source.Keys {
		v := q.keys.Get(k.Env)
		if len(v) < 4 {
			continue
		}
		for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v), base64.StdEncoding.EncodeToString([]byte(v))} {
			text = strings.ReplaceAll(text, form, "***")
		}
	}
	return cleanText(text)
}

// tally counts what only one source knows. It keeps hashes, because there can
// be millions of findings.
type tally struct {
	seed maphash.Seed
	mu   sync.Mutex
	by   map[uint64]int // the source, or -1 for several
}

func (t *tally) add(what string, source int) {
	h := maphash.String(t.seed, what)
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.by[h]; ok && old != source {
		source = -1
	}
	t.by[h] = source
}

func (t *tally) only(sources int) []int64 {
	out := make([]int64, sources)
	for _, s := range t.by {
		if s >= 0 {
			out[s]++
		}
	}
	return out
}

// Problems sums up the sources that did not answer as they should, in one line
// per kind of problem.
func Problems(stats []model.SourceStats) []string {
	var out []string
	for _, p := range []struct{ state, text string }{
		{StateFailed, "sources failed"}, {StatePartial, "sources gave only a part"}, {StateLeftOut, "sources left out after a failure"},
	} {
		var names []string
		for _, s := range stats {
			if s.State == p.state {
				names = append(names, s.Name)
			}
		}
		if len(names) > 0 {
			out = append(out, fmt.Sprintf("%d of %d %s: %s", len(names), len(stats), p.text, strings.Join(names, " ")))
		}
	}
	return out
}
