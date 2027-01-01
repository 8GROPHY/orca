package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/source"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// runTask executes a claimed task and records its outcome. It returns an
// error only when the job as a whole cannot continue.
func (x *execution) runTask(ctx context.Context, t model.Task, slots chan struct{}, tell func(kind int, err error)) error {
	start := time.Now()
	s := &sink{x: x, tool: t.Tool, host: t.Host(), ctx: context.WithoutCancel(ctx), blocked: map[string]int{}}
	res, err := x.execute(ctx, t, s, slots, tell)
	if ferr := s.flush(); ferr != nil {
		return fmt.Errorf("store results of %s: %w", t.Tool, ferr)
	}
	if len(s.blocked) > 0 {
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(s.blocked)) {
			parts = append(parts, fmt.Sprintf("%s=%d", k, s.blocked[k]))
		}
		if err := x.Store.Audit(s.ctx, x.job.ID, "requests_blocked", t.Tool+" "+urlx.Redact(t.Seed)+" "+strings.Join(parts, " ")); err != nil {
			return err
		}
	}
	for kind, n := range t.Stats.Blocked { // by earlier attempts
		s.blocked[kind] += n
	}
	t.FinishedAt = time.Now()
	t.Stats = model.TaskStats{
		ToolVersion: x.Runner.Version(t.Tool), DurationMS: (time.Since(start) - s.waited).Milliseconds(),
		Lines: res.Lines, Findings: res.Findings, Unparsed: res.Unparsed, TimedOut: res.TimedOut,
		Invalid: s.invalid, OutOfScope: s.rejected, Requests: t.Stats.Requests + s.requests, Shared: t.Stats.Shared + s.shared, Blocked: s.blocked, BudgetHit: s.budgetHit,
		CPUMillis: res.CPU.Milliseconds(), MaxRSSKBytes: res.MaxRSSKBytes, Warnings: slices.Concat(s.warnings, res.Warnings),
		Sources: res.Sources,
	}
	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), store.ErrLease) {
			return nil // the task belongs to another process now
		}
		// Interrupted: record what was sent and leave the task for later. The
		// job's conclusion cancels it if there is no later.
		t.State, t.Attempts, t.FinishedAt = model.TaskQueued, t.Attempts-1, time.Time{}
		return x.Store.FinishTask(s.ctx, t, time.Time{})
	}
	if err == nil {
		err = s.verdict(t.Tool, res)
	}
	t.Stats.NoAnswer = errors.Is(err, errNoAnswer)
	var notBefore time.Time
	switch {
	case err == nil:
		t.State = model.TaskCompleted
	case errors.Is(err, proxy.ErrNoAddress):
		t.State, t.Error = model.TaskSkipped, err.Error()
	case errors.Is(err, adapter.ErrPermanent) || t.Attempts > x.profile.Retries:
		t.State, t.Error = model.TaskFailed, err.Error()
	default:
		t.State, t.Error = model.TaskRetrying, err.Error()
		notBefore = time.Now().Add(x.backoff(t.Attempts))
	}
	x.Log.Info("task finished", "tool", t.Tool, "seed", urlx.Redact(t.Seed), "state", t.State, "attempt", t.Attempts,
		"findings", t.Stats.Findings, "requests", t.Stats.Requests, "duration_ms", t.Stats.DurationMS, "error", t.Error)
	if err := x.Store.FinishTask(s.ctx, t, notBefore); err != nil {
		return err
	}
	if x.Progress != nil {
		x.progressMu.Lock()
		defer x.progressMu.Unlock()
		x.Progress(t)
	}
	return nil
}

// execute runs the tool of a task as soon as there is a free slot; see loop for
// tell.
func (x *execution) execute(ctx context.Context, t model.Task, s *sink, slots chan struct{}, tell func(kind int, err error)) (res adapter.Result, err error) {
	// Scope is checked again here because it may have changed since planning.
	if len(t.URLs) > 0 {
		t.URLs = slices.DeleteFunc(t.URLs, func(u string) bool { return x.checkSeed(u) != nil })
		if len(t.URLs) == 0 {
			return res, adapter.Permanent(errors.New("no URL of this task is in scope anymore"))
		}
		s.onlyNew = map[string]bool{}
		for _, u := range t.URLs {
			s.onlyNew[u] = true
		}
	} else if t.Tool == adapter.OSINT {
		if err := x.question(ctx, t, &adapter.Spec{}); err != nil { // before it waits for a slot
			return res, err
		}
	} else if err := x.checkSeed(t.Seed); err != nil {
		return res, err
	}
	var a adapter.Adapter
	seed := t.Seed
	if t.Tool != adapter.Builtin {
		if a, err = adapter.Get(t.Tool); err != nil {
			return res, adapter.Permanent(err)
		}
		if a.Mode() == adapter.Active && !strings.Contains(seed, "://") {
			// Meanwhile, another task may start: a host that does not answer keeps
			// no slot busy.
			tell(taskAway, nil)
			seed, err = x.probe(ctx, seed, t.Attempts, s)
			tell(taskBack, nil)
			var blocked *proxy.BlockedError
			if errors.As(err, &blocked) && blocked.Kind == proxy.BlockBudget {
				s.budgetHit = true
				return res, nil
			}
			if err != nil {
				return res, err
			}
		}
	}
	start := time.Now()
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return res, ctx.Err()
	}
	defer func() { <-slots }()
	s.waited = time.Since(start)
	if ctx.Err() != nil { // both were possible
		return res, ctx.Err()
	}
	if t.Tool == adapter.Builtin {
		return x.open(ctx, t, s)
	}
	if t.Tool == adapter.OSINT {
		spec := adapter.Spec{Seed: seed, Timeout: time.Duration(x.profile.Timeout)}
		if err := x.question(ctx, t, &spec); err != nil {
			return res, err
		}
		res, err := x.Runner.Run(ctx, t.Tool, spec, s.finding)
		for _, st := range res.Sources {
			if st.State == source.StateAnswered || st.State == source.StateNothing || st.State == source.StatePartial {
				s.answered++
			}
		}
		return res, err
	}
	dir, err := os.MkdirTemp("", "orca-task-")
	if err != nil {
		return res, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	p := x.profile
	spec := adapter.Spec{
		Seed: seed, URLs: t.URLs, Depth: p.Depth, RatePerSec: x.toolRate(),
		// The proxy delays requests to keep the rate; too many in flight would
		// only run into the tool's own request timeout.
		Concurrency: min(p.Concurrency, max(1, int(p.RatePerHost*10))),
		Timeout:     time.Duration(p.Timeout), JavaScript: p.JavaScript, Headless: p.Headless, WorkDir: dir,
	}
	if a.Mode() == adapter.Active {
		px, err := x.gate.Start(ctx, s.hooks())
		if err != nil {
			return res, err
		}
		defer px.Close()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, x.gate.CertPEM(), 0o600); err != nil {
			return res, err
		}
		spec.ProxyURL = px.URL()
		// Covers code paths that ignore the tool's proxy flag, such as
		// GoSpider's robots.txt lookup.
		spec.Env = []string{
			"HTTP_PROXY=" + px.URL(), "HTTPS_PROXY=" + px.URL(), "ALL_PROXY=" + px.URL(), "NO_PROXY=",
			"http_proxy=" + px.URL(), "https_proxy=" + px.URL(), "all_proxy=" + px.URL(), "no_proxy=",
			"SSL_CERT_FILE=" + ca, "SSL_CERT_DIR=" + dir,
		}
	} else {
		relay, err := proxy.StartRelay(ctx, x.Getenv)
		if err != nil {
			return res, err
		}
		defer func() {
			relay.Close()
			s.answered, s.warnings = relay.Outcome()
		}()
		spec.ProxyURL = relay.URL()
	}
	return x.Runner.Run(ctx, t.Tool, spec, s.finding)
}

// toolRate is the limit for a crawler that has one of its own. The proxy
// enforces the rate of the profile in any case. A crawler that also gets pages
// from another one has to be faster than that, or it would wait for nothing.
func (x *execution) toolRate() int {
	crawlers := 0
	for _, a := range x.tools {
		if a.Mode() == adapter.Active {
			crawlers++
		}
	}
	if x.profile.SharePages && crawlers > 1 {
		return int(x.profile.RatePerHost * 10)
	}
	return int(x.profile.RatePerHost)
}

func (x *execution) checkSeed(seed string) error {
	if !strings.Contains(seed, "://") {
		if d := x.checkHost(seed); !d.Allowed {
			return adapter.Permanent(fmt.Errorf("%s is no longer in scope: %s", seed, d.Reason))
		}
		return nil
	}
	u, err := urlx.Parse(seed)
	if err != nil {
		return adapter.Permanent(err)
	}
	if d := x.gate.Check(u); !d.Allowed {
		return adapter.Permanent(fmt.Errorf("%s is no longer in scope: %s", urlx.Redact(seed), d.Reason))
	}
	return nil
}

// probe finds a host's scheme once per job. A failure counts for every tool
// that is on the same attempt, so a dead host is tried once per retry and not
// once per retry and tool.
func (x *execution) probe(ctx context.Context, host string, attempt int, s *sink) (string, error) {
	x.probeMu.Lock()
	p := x.probes[host]
	if p == nil {
		p = &probe{}
		x.probes[host] = p
	}
	x.probeMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.url != "" {
		return p.url, nil
	}
	if p.rounds >= attempt {
		return "", p.err
	}
	u, err := x.gate.Probe(ctx, host, s.hooks())
	switch {
	case err == nil:
		p.url = u
	case ctx.Err() != nil: // interrupted, which says nothing about the host
	default:
		if !errors.Is(err, proxy.ErrNoAddress) {
			err = fmt.Errorf("%w: %w", errNoAnswer, err)
		}
		p.err, p.rounds = err, p.rounds+1
	}
	return u, err
}

const batchSize = 250

// sink normalizes, scope-checks and batches one task's results. Flushing
// happens in the caller's goroutine, so slow storage slows the tool down.
type sink struct {
	x    *execution
	tool string
	host string
	ctx  context.Context // survives interruption, so results are not lost

	onlyNew  map[string]bool // see proxy.Hooks
	answered int             // archives or sources, set when a passive task ends
	warnings []string
	waited   time.Duration // for a free slot

	mu                          sync.Mutex
	batch                       model.Batch
	err                         error
	invalid, rejected, requests int64
	observed, shared            int64
	blocked                     map[string]int
	budgetHit                   bool
	copies                      map[string]map[string]bool // addresses by the content of their page, see repeated
}

func (s *sink) finding(f adapter.Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Asset != nil {
		a := *f.Asset
		a.Source = f.Source
		d := s.x.checkHost(a.Host)
		if a.InScope = d.Allowed; !d.Allowed {
			a.Reason = d.Reason
		}
		s.batch.Assets = append(s.batch.Assets, a)
		return s.maybeFlush()
	}
	u, err := urlx.Parse(f.URL)
	if err != nil {
		s.invalid++
		return s.err
	}
	return s.add(u, f.Source, f.Parent)
}

// add records a URL that the tool found, or its refusal.
func (s *sink) add(u urlx.URL, source, parent string) error {
	if d := s.x.gate.Check(u); !d.Allowed {
		s.rejected++
		s.batch.Rejected = append(s.batch.Rejected, model.Rejected{URL: u.Normalized, Tool: s.tool, Reason: d.Reason})
		return s.maybeFlush()
	}
	if parent != "" {
		if p, err := urlx.Parse(parent); err == nil {
			parent = p.Normalized
		} else {
			parent = ""
		}
	}
	s.batch.Discoveries = append(s.batch.Discoveries, model.Discovery{URL: u, Tool: s.tool, Source: source, Parent: parent, Seen: time.Now(),
		CrossHost: adapter.IsActive(s.tool) && u.Host != s.host})
	return s.maybeFlush()
}

func (s *sink) hooks() proxy.Hooks {
	h := proxy.Hooks{
		OnlyNew: s.onlyNew, Content: s.content, Named: s.named, Repeated: s.repeated,
		Request: func() { s.mu.Lock(); s.requests++; s.mu.Unlock() },
		Observe: func(o model.Observation) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.observed++
			s.batch.Observations = append(s.batch.Observations, o)
			_ = s.maybeFlush() // the error is kept and returned by flush
		},
		Redirect: func(from, to urlx.URL) {
			s.mu.Lock()
			defer s.mu.Unlock()
			_ = s.add(to, "redirect", from.Normalized)
		},
		Blocked: func(kind, raw, _ string) {
			s.mu.Lock()
			defer s.mu.Unlock()
			u, err := urlx.Parse(raw)
			if err == nil && adapter.IsToolTraffic(s.tool, u.Host) {
				return
			}
			s.blocked[kind]++
			s.budgetHit = s.budgetHit || kind == proxy.BlockBudget
			switch {
			case err != nil:
			case kind == proxy.BlockScope:
				_ = s.add(u, "", "")
			case kind == proxy.BlockWrite: // the address is worth knowing, and the tool may not report it
				s.batch.Discoveries = append(s.batch.Discoveries, model.Discovery{URL: u, Tool: s.tool, Source: model.SourceWrite, Seen: time.Now()})
				_ = s.maybeFlush()
			}
		},
	}
	if s.x.profile.SharePages {
		h.Shared = func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.shared++
			s.observed++ // the host answers
		}
	}
	return h
}

func (s *sink) maybeFlush() error {
	if s.err == nil && s.batch.Len() >= batchSize {
		s.write()
	}
	return s.err
}

func (s *sink) write() {
	s.err = s.x.Store.Ingest(s.ctx, s.x.job.Seq, s.x.job.ProgramID, s.batch)
	s.batch = model.Batch{}
}

func (s *sink) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.write()
	}
	return s.err
}

// verdict turns a clean exit without evidence of work into a failure, because
// the tools exit successfully even when the target is unreachable.
func (s *sink) verdict(tool string, res adapter.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res.TimedOut && res.Findings == 0 {
		return fmt.Errorf("%s timed out without results", tool)
	}
	if warnings := slices.Concat(s.warnings, res.Warnings); res.Findings == 0 && s.answered == 0 && len(warnings) > 0 {
		who := "archive"
		if tool == adapter.OSINT {
			who = "source"
		}
		return fmt.Errorf("no %s answered: %s", who, strings.Join(warnings, ", "))
	}
	if adapter.IsActive(tool) && s.observed == 0 && !s.budgetHit && (tool != adapter.Builtin || res.Findings == 0) {
		return errNoAnswer
	}
	return nil
}
