// Package diff compares two runs of a program: what is new, what answers
// differently, and what was not found again.
package diff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
)

// Result is what changed from one run to another. The lists hold the most
// promising endpoints first.
type Result struct {
	Program string `json:"program"`
	From    Run    `json:"from"`
	To      Run    `json:"to"`
	// Notes say why a difference may come from the runs and not the target.
	Notes   []string      `json:"notes"`
	Totals  Totals        `json:"totals"`
	Hosts   []Host        `json:"hosts"`
	New     []Endpoint    `json:"new_endpoints"`
	Changed []Change      `json:"changed_endpoints"`
	Routes  []model.Route `json:"new_in_code"` // that are not endpoints of the run
	Missing []Endpoint    `json:"not_found_again"`
}

// Run is one side of the comparison.
type Run struct {
	ID        string         `json:"id"`
	State     model.JobState `json:"state"`
	CreatedAt time.Time      `json:"created_at"`
}

// Totals count the changes, also those that Options.Limit leaves out.
type Totals struct {
	Hosts   int `json:"hosts"`
	New     int `json:"new_endpoints"`
	Never   int `json:"never_seen_before"` // of the new ones, by any run
	Changed int `json:"changed_endpoints"`
	Scripts int `json:"changed_scripts"` // of the changed ones
	Leads   int `json:"new_leads"`       // on endpoints that both runs found
	Routes  int `json:"new_in_code"`
	Missing int `json:"not_found_again"`
}

// Any reports whether the runs differ in a way that deserves attention. What
// was only not found again does not count.
func (t Totals) Any() bool { return t.Hosts+t.New+t.Changed+t.Routes > 0 }

// Host is a host that is new or has another status than before.
type Host struct {
	Host string `json:"host"`
	From string `json:"from,omitempty"` // empty when it is new
	To   string `json:"to,omitempty"`   // empty when only its URLs were found
}

// Endpoint is an endpoint that only one of the runs found.
type Endpoint struct {
	*export.Endpoint
	// Never is set when no earlier run of the program saw it.
	Never bool `json:"never_seen_before"`
}

// Change is an endpoint that both runs found, with what differs.
type Change struct {
	Endpoint string   `json:"endpoint"`
	Score    int      `json:"score"`
	Statuses *Moved   `json:"statuses,omitempty"`
	Params   []string `json:"new_params,omitempty"`
	Methods  []string `json:"new_methods_in_code,omitempty"`
	Leads    []string `json:"new_leads,omitempty"` // titles of patterns
	Script   bool     `json:"script_changed,omitempty"`
}

// Moved is a set of status codes before and after.
type Moved struct {
	From []int `json:"from"`
	To   []int `json:"to"`
}

// What names every difference in words.
func (c Change) What() []string {
	var out []string
	if c.Statuses != nil {
		out = append(out, fmt.Sprintf("answered %s, now %s", codes(c.Statuses.From), codes(c.Statuses.To)))
	}
	if len(c.Leads) > 0 {
		out = append(out, "new lead: "+strings.Join(c.Leads, ", "))
	}
	if len(c.Params) > 0 {
		out = append(out, "new parameters: "+strings.Join(c.Params, ", "))
	}
	if len(c.Methods) > 0 {
		out = append(out, "code now sends "+strings.Join(c.Methods, ", "))
	}
	if c.Script {
		out = append(out, "the script has other content")
	}
	return out
}

func codes(list []int) string {
	return strings.ReplaceAll(strings.Trim(fmt.Sprint(list), "[]"), " ", "/")
}

// Options limit a comparison.
type Options struct {
	Filter         store.Filter
	MinScore       int // of new and changed endpoints
	Limit          int // of every list; 0 means no limit
	Scorer         *intel.Scorer
	IncludeSecrets bool
}

// Previous returns the run to compare job with: the latest finished run before
// it that had the same targets and settings, or else the latest finished run
// before it. It is nil if there is none.
func Previous(ctx context.Context, s store.Store, job model.Job) (*model.Job, error) {
	jobs, err := s.Jobs(ctx, job.Program, 1<<30)
	if err != nil {
		return nil, err
	}
	want, err := targets(ctx, s, job)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs { // newest first
		if j.Seq >= job.Seq || !finished(j) || !bytes.Equal(j.Settings, job.Settings) {
			continue
		}
		if got, err := targets(ctx, s, j); err != nil {
			return nil, err
		} else if slices.Equal(got, want) {
			return &j, nil
		}
	}
	return intel.Earlier(ctx, s, job)
}

func finished(j model.Job) bool { return j.State == model.JobCompleted || j.State == model.JobPartial }

// Pick returns the runs to compare. An empty ID means the latest finished run
// of the program, and for from the Previous one.
func Pick(ctx context.Context, s store.Store, program, from, to string) (a, b model.Job, err error) {
	if to != "" {
		if b, err = s.Job(ctx, to); err != nil {
			return a, b, err
		}
	} else {
		if from != "" {
			if a, err = s.Job(ctx, from); err != nil {
				return a, b, err
			}
			if program == "" {
				program = a.Program
			}
		}
		jobs, err := s.Jobs(ctx, program, 1<<30)
		if err != nil {
			return a, b, err
		}
		i := slices.IndexFunc(jobs, finished)
		if i < 0 {
			return a, b, errors.New("there is no finished run to compare")
		}
		b = jobs[i]
	}
	if from != "" {
		a, err = s.Job(ctx, from)
	} else {
		var earlier *model.Job
		if earlier, err = Previous(ctx, s, b); err == nil && earlier == nil {
			err = fmt.Errorf("program %s has no finished run before %s, so there is nothing to compare it with", b.Program, b.ID)
		} else if err == nil {
			a = *earlier
		}
	}
	switch {
	case err != nil:
		return a, b, err
	case a.Seq == b.Seq:
		return a, b, fmt.Errorf("cannot compare run %s with itself", a.ID)
	case a.ProgramID != b.ProgramID:
		return a, b, fmt.Errorf("run %s belongs to program %s and run %s to program %s", a.ID, a.Program, b.ID, b.Program)
	}
	return a, b, nil
}

// Compare returns what changed from one run to the other.
func Compare(ctx context.Context, s store.Store, from, to model.Job, o Options) (*Result, error) {
	c := &comparison{o: o, res: &Result{Program: to.Program, From: run(from), To: run(to)}}
	if c.o.Limit <= 0 {
		c.o.Limit = 1 << 62
	}
	c.created.Limit, c.changed.Limit, c.missing.Limit = c.o.Limit, c.o.Limit, c.o.Limit
	hostsBefore, hostsNow := map[string]bool{}, map[string]bool{}

	reader := func(j model.Job) *intel.Reader {
		return &intel.Reader{Store: s, Job: j, Filter: intel.Filter{Filter: o.Filter}, Scorer: o.Scorer}
	}
	nextOld, stopOld := iter.Pull2(reader(from).Endpoints(ctx))
	defer stopOld()
	nextNew, stopNew := iter.Pull2(reader(to).Endpoints(ctx))
	defer stopNew()
	a, err, okA := nextOld()
	b, errB, okB := nextNew()
	for err = errors.Join(err, errB); err == nil && (okA || okB); {
		order := 0
		switch {
		case !okB:
			order = -1
		case !okA:
			order = 1
		default:
			order = intel.Order(a, b)
		}
		switch {
		case order < 0:
			c.gone(a)
		case order > 0:
			c.found(b)
		default:
			c.both(a, b)
		}
		if order <= 0 {
			hostsBefore[a.URL.Host] = true
			a, err, okA = nextOld()
		}
		if order >= 0 {
			hostsNow[b.URL.Host] = true
			b, errB, okB = nextNew()
			err = errors.Join(err, errB)
		}
	}
	if err != nil {
		return nil, err
	}
	r := c.res
	r.New, r.Changed, r.Missing = c.created.List(), c.changed.List(), c.missing.List()
	if r.Hosts, err = hosts(ctx, s, from, to, o.Filter, hostsBefore, hostsNow); err != nil {
		return nil, err
	}
	r.Totals.Hosts = len(r.Hosts)
	if r.Routes, err = c.routes(ctx, s, from, to); err != nil {
		return nil, err
	}
	r.Totals.Routes = len(r.Routes)
	r.Shorten(c.o.Limit)
	r.Notes, err = notes(ctx, s, from, to)
	return r, err
}

func run(j model.Job) Run { return Run{ID: j.ID, State: j.State, CreatedAt: j.CreatedAt} }

type comparison struct {
	o       Options
	res     *Result
	created intel.Top[Endpoint]
	missing intel.Top[Endpoint]
	changed intel.Top[Change]
}

// rank keeps endpoints without any points in the lists, at their end.
func rank(e *intel.Endpoint) int { return e.Score + 1 }

func (c *comparison) export(e *intel.Endpoint) Endpoint {
	return Endpoint{Endpoint: export.NewEndpoint(e, !c.o.IncludeSecrets), Never: e.New}
}

func (c *comparison) gone(e *intel.Endpoint) {
	if !e.Reported || e.Score < c.o.MinScore {
		return
	}
	c.res.Totals.Missing++
	out := c.export(e)
	out.Never = false // it says nothing here
	c.missing.Add(rank(e), e.Key, out)
}

func (c *comparison) found(e *intel.Endpoint) {
	if !e.Reported || e.Score < c.o.MinScore {
		return
	}
	c.res.Totals.New++
	if e.New {
		c.res.Totals.Never++
	}
	c.created.Add(rank(e), e.Key, c.export(e))
}

func (c *comparison) both(a, b *intel.Endpoint) {
	if b.Score < c.o.MinScore {
		return
	}
	out := Change{Endpoint: b.Key, Score: b.Score, Params: added(a.Params, b.Params), Script: len(a.Scripts) > 0 && len(added(a.Scripts, b.Scripts)) > 0}
	if len(a.Statuses) > 0 && len(b.Statuses) > 0 && len(added(a.Statuses, b.Statuses)) == len(b.Statuses) {
		// The variants of an endpoint can answer differently, and runs open
		// different ones. So this counts only if no answer is the same.
		out.Statuses = &Moved{a.Statuses, b.Statuses}
	}
	for _, m := range added(a.NamedMethods, b.NamedMethods) {
		if m != "GET" && m != "HEAD" {
			out.Methods = append(out.Methods, m)
		}
	}
	before := map[string]bool{}
	for _, h := range a.Hits {
		before[h.Rule.ID] = true
	}
	for _, h := range b.Hits {
		if !before[h.Rule.ID] && h.Rule.PriorityFor(b.Gone()) != analyze.None {
			before[h.Rule.ID] = true
			out.Leads = append(out.Leads, h.Rule.Title)
		}
	}
	if out.Statuses == nil && !out.Script && len(out.Params)+len(out.Methods)+len(out.Leads) == 0 {
		return
	}
	if !c.o.IncludeSecrets {
		out.Endpoint = analyze.Display(out.Endpoint)
		for i, p := range out.Params {
			out.Params[i] = analyze.Hide(p)
		}
	}
	t := &c.res.Totals
	t.Changed++
	t.Leads += len(out.Leads)
	if out.Script {
		t.Scripts++
	}
	c.changed.Add(rank(b), b.Key, out)
}

// added returns what is in b but not in a.
func added[T comparable](a, b []T) []T {
	var out []T
	for _, v := range b {
		if !slices.Contains(a, v) {
			out = append(out, v)
		}
	}
	return out
}

// always is later than anything in the database.
var always = time.UnixMilli(1 << 52)

// routes returns what only the code of the later run names, except for what is
// an endpoint of the program anyway.
func (c *comparison) routes(ctx context.Context, s store.Store, from, to model.Job) ([]model.Route, error) {
	before, err := s.Routes(ctx, from.Seq, c.o.Filter)
	if err != nil {
		return nil, err
	}
	now, err := s.Routes(ctx, to.Seq, c.o.Filter)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range before {
		known[r.Method+" "+r.Target] = true
	}
	out := []model.Route{}
	for _, r := range now {
		key := r.Method + " " + r.Target
		if known[key] {
			continue
		}
		known[key] = true
		if r.Host != "" && !strings.Contains(r.Target, "{") {
			if endpoint, err := s.KnownBefore(ctx, to.ProgramID, r.Target, always); err != nil {
				return nil, err
			} else if endpoint {
				continue // the other lists have it, if anything is new about it
			}
		}
		if !c.o.IncludeSecrets {
			r.Target, r.Page = analyze.Display(r.Target), analyze.Display(r.Page)
		}
		out = append(out, r)
	}
	return out, nil
}

// hosts lists the hosts of the later run that are new or have another status.
func hosts(ctx context.Context, s store.Store, from, to model.Job, f store.Filter, before, now map[string]bool) ([]Host, error) {
	status := func(j model.Job, seen map[string]bool) (map[string]string, error) {
		list, err := export.Hosts(ctx, s, j)
		out := map[string]string{}
		for h := range seen {
			out[h] = "" // only its URLs were found
		}
		for _, h := range list {
			if f.Selects(h.Host) && h.Status != export.HostSkipped {
				out[h.Host] = h.Status
			}
		}
		return out, err
	}
	a, err := status(from, before)
	if err != nil {
		return nil, err
	}
	b, err := status(to, now)
	if err != nil {
		return nil, err
	}
	out := []Host{}
	for _, h := range slices.Sorted(maps.Keys(b)) {
		old, known := a[h]
		switch {
		case !known:
			out = append(out, Host{Host: h, To: b[h]})
		case old != "" && b[h] != "" && old != b[h]:
			out = append(out, Host{h, old, b[h]})
		}
	}
	return out, nil
}

// notes compares the conditions of the runs.
func notes(ctx context.Context, s store.Store, from, to model.Job) ([]string, error) {
	out := []string{}
	for _, j := range []model.Job{from, to} {
		if j.State != model.JobCompleted {
			out = append(out, fmt.Sprintf("Run %s is %s, so it may have missed something.", j.ID, strings.ReplaceAll(string(j.State), "_", " ")))
		}
		st, err := s.Stats(ctx, j.Seq)
		if err != nil {
			return nil, err
		}
		if n := st.TimedOut + st.BudgetHit + st.Warnings; n > 0 && j.State == model.JobCompleted {
			out = append(out, fmt.Sprintf("In run %s, %d tasks reached a limit or had problems with a source.", j.ID, n))
		}
	}
	if from.ScopeRevision != to.ScopeRevision {
		out = append(out, fmt.Sprintf("The scope changed from revision %d to %d.", from.ScopeRevision, to.ScopeRevision))
	}
	if !bytes.Equal(from.Settings, to.Settings) {
		out = append(out, "The runs used different settings, such as the profile, the tools or the depth.")
	}
	a, err := targets(ctx, s, from)
	if err != nil {
		return nil, err
	}
	b, err := targets(ctx, s, to)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(a, b) {
		out = append(out, "The runs started from different targets.")
	}
	return out, nil
}

func targets(ctx context.Context, s store.Store, j model.Job) ([]string, error) {
	list, err := s.Targets(ctx, j.Seq)
	var out []string
	for _, t := range list {
		if t.Kind == target.KindHost || t.Kind == target.KindURL {
			out = append(out, t.Value)
		}
	}
	slices.Sort(out)
	return out, err
}
