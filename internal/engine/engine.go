// Package engine plans and executes reconnaissance jobs.
package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/source"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// InputSource is the tool name recorded for URLs supplied by the researcher.
const InputSource = "input"

// maxSeedsPerOrigin bounds crawl tasks when a large URL list is imported. All
// listed URLs are still recorded; only the number of starting points is capped.
const maxSeedsPerOrigin = 5

// Errors with a meaning for the caller.
var (
	ErrNoTargets = errors.New("no target is in scope")
	ErrFinished  = errors.New("run is already complete")
	errCancelled = errors.New("cancelled by request")
	errNoAnswer  = errors.New("the target did not answer")
)

// Runner executes a tool. Tests replace it with a scripted implementation.
type Runner interface {
	Version(tool string) string
	Run(ctx context.Context, tool string, spec adapter.Spec, emit func(adapter.Finding) error) (adapter.Result, error)
}

// ToolRunner runs installed tools, and asks external sources.
type ToolRunner struct {
	Tools   map[string]adapter.Info
	Sources *source.Runner // for the tool osint
}

// Version implements Runner.
func (r ToolRunner) Version(tool string) string { return r.Tools[tool].Version }

// Run implements Runner.
func (r ToolRunner) Run(ctx context.Context, tool string, spec adapter.Spec, emit func(adapter.Finding) error) (adapter.Result, error) {
	a, err := adapter.Get(tool)
	if err != nil {
		return adapter.Result{}, adapter.Permanent(err)
	}
	if tool == adapter.OSINT {
		return r.ask(ctx, a, spec, emit)
	}
	return adapter.Run(ctx, a, r.Tools[tool].Path, spec, emit)
}

// Engine executes jobs on this machine.
type Engine struct {
	Store   store.Store
	Runner  Runner
	Log     *slog.Logger
	Workers int
	// Program returns the configured ceilings and headers of a program.
	Program func(name string) config.Program
	Getenv  func(string) string
	// Progress, when set, is called after every task, one call at a time.
	Progress func(model.Task)

	leaseTTL    time.Duration // 0 means defaultLeaseTTL
	backoffBase time.Duration // 0 means defaultBackoff
}

const (
	defaultLeaseTTL = 30 * time.Second
	defaultBackoff  = 5 * time.Second
	maxBackoff      = 5 * time.Minute
)

// settings is the immutable snapshot stored with a job.
type settings struct {
	Profile config.Profile    `json:"profile"`
	Resolve map[string]string `json:"resolve,omitempty"`
}

// Request describes a new run.
type Request struct {
	Program     model.Program
	ProfileName string
	Profile     config.Profile
	Resolve     map[string]string
	Targets     []model.Target
	Output      model.JobOutput
}

// Repeat returns the request for a new run like job: with the same targets,
// settings and output, but with the scope and the ceilings of today.
func (e *Engine) Repeat(ctx context.Context, job model.Job) (Request, error) {
	var set settings
	if err := json.Unmarshal(job.Settings, &set); err != nil {
		return Request{}, fmt.Errorf("settings of run %s: %w", job.ID, err)
	}
	p, err := e.Store.Program(ctx, job.Program)
	if err != nil {
		return Request{}, err
	}
	targets, err := e.Store.Targets(ctx, job.Seq)
	if err != nil {
		return Request{}, err
	}
	targets = slices.DeleteFunc(targets, func(t model.Target) bool { return t.Kind == target.KindInvalid || t.Kind == target.KindDiscovered })
	return Request{Program: p, ProfileName: job.Profile, Profile: set.Profile.Capped(e.Program(job.Program)), Resolve: set.Resolve,
		Targets: targets, Output: job.Output}, nil
}

// LoadPolicy builds the policy of a scope revision (0 means current).
func LoadPolicy(ctx context.Context, s store.Store, programID int64, revision int) (*scope.Policy, model.ScopeRevision, error) {
	rev, err := s.Scope(ctx, programID, revision)
	if err != nil {
		return nil, rev, err
	}
	rules := make([]scope.Rule, 0, len(rev.Rules))
	for _, r := range rev.Rules {
		rule, err := scope.ParseRule(r.Pattern, r.Exclude)
		if err != nil {
			return nil, rev, fmt.Errorf("stored scope revision %d: %w", rev.Revision, err)
		}
		rules = append(rules, rule)
	}
	return scope.NewPolicy(rules), rev, nil
}

// Create validates targets and persists a pending job with its tasks. The
// returned targets carry the scope decision for each input.
func (e *Engine) Create(ctx context.Context, req Request) (model.Job, []model.Target, error) {
	var job model.Job
	policy, rev, err := LoadPolicy(ctx, e.Store, req.Program.ID, 0)
	if err != nil {
		return job, nil, err
	}
	tools, err := resolveTools(req.Profile.Tools)
	if err != nil {
		return job, nil, err
	}
	targets := target.Dedup(req.Targets)
	var tasks []model.Task
	var batch model.Batch
	now := time.Now()
	origins := map[string][]string{}
	passive := map[string]bool{}
	var public []string // hosts to ask external sources about
	accepted := 0
	for i := range targets {
		t := &targets[i]
		if t.Kind == target.KindInvalid {
			continue
		}
		var u urlx.URL
		seed := "https://" + t.Value + "/"
		var d scope.Decision
		if t.Kind == target.KindURL {
			if u, err = urlx.Parse(t.Original); err != nil {
				return job, nil, fmt.Errorf("target %q: %w", t.Original, err)
			}
			d, seed = policy.CheckURL(u), u.Normalized
		} else {
			if strings.Contains(t.Value, ":") {
				seed = "https://[" + t.Value + "]/"
			}
			d = policy.CheckHost(t.Host)
		}
		t.Accepted, t.Reason = d.Allowed, d.Reason
		if !d.Allowed {
			continue
		}
		usable := 0
		for _, a := range tools {
			if a.Validate(planSpec(a, seed, t.Host)) == nil {
				usable++
			}
		}
		if usable == 0 {
			t.Accepted, t.Reason = false, "none of the selected tools can process this target"
			continue
		}
		accepted++
		if t.Kind == target.KindURL {
			batch.Discoveries = append(batch.Discoveries, model.Discovery{URL: u, Tool: InputSource, Source: "target", Seen: now})
			origins[u.Origin()] = append(origins[u.Origin()], u.Normalized)
		} else {
			tasks = append(tasks, activeTasks(tools, t.Value, seed)...)
		}
		if !passive[t.Host] && policy.CheckHost(t.Host).Allowed {
			passive[t.Host] = true
			for _, a := range tools {
				if a.Mode() != adapter.Passive || a.Validate(planSpec(a, seed, t.Host)) != nil {
					continue
				}
				if a.Name() == adapter.OSINT {
					public = append(public, t.Host)
				} else {
					tasks = append(tasks, model.Task{Tool: a.Name(), Seed: t.Host})
				}
			}
		}
	}
	if accepted == 0 {
		return job, targets, ErrNoTargets
	}
	for origin, urls := range origins {
		for _, s := range pickSeeds(policy, origin, urls) {
			tasks = append(tasks, activeTasks(tools, s, s)...)
		}
	}
	for _, d := range domains(public) {
		tasks = append(tasks, model.Task{Tool: adapter.OSINT, Seed: d})
	}
	if len(tasks) == 0 {
		return job, targets, fmt.Errorf("%w for the selected tools: passive tools need a whole host in scope", ErrNoTargets)
	}
	// Go through all targets with one tool before the next. Tools running at
	// the same time then work on different hosts and do not share a host's rate.
	slices.SortFunc(tasks, func(a, b model.Task) int {
		return cmp.Or(cmp.Compare(slices.Index(req.Profile.Tools, a.Tool), slices.Index(req.Profile.Tools, b.Tool)), strings.Compare(a.Seed, b.Seed))
	})
	snap, err := json.Marshal(settings{Profile: req.Profile, Resolve: req.Resolve})
	if err != nil {
		return job, targets, err
	}
	job = model.Job{ProgramID: req.Program.ID, Program: req.Program.Name, ScopeRevision: rev.Revision,
		State: model.JobPending, Profile: req.ProfileName, Settings: snap, Output: req.Output, CreatedAt: now.UTC().Truncate(time.Millisecond)}
	base := "run-" + job.CreatedAt.Format("20060102-150405")
	for n := 1; ; n++ {
		job.ID = base
		if n > 1 {
			job.ID = fmt.Sprintf("%s-%d", base, n)
		}
		err := e.Store.CreateJob(ctx, &job, targets, tasks, batch)
		if errors.Is(err, store.ErrExists) && n < 1000 {
			continue // another run started in the same second
		}
		if err != nil {
			return job, targets, err
		}
		break
	}
	return job, targets, e.Store.Audit(ctx, job.ID, "job_created",
		fmt.Sprintf("program=%s scope_revision=%d targets=%d tasks=%d", job.Program, rev.Revision, accepted, len(tasks)))
}

func resolveTools(names []string) ([]adapter.Adapter, error) {
	var out []adapter.Adapter
	for _, n := range names {
		a, err := adapter.Get(n)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// planSpec is a minimal spec for asking an adapter whether it accepts a seed.
func planSpec(a adapter.Adapter, seedURL, host string) adapter.Spec {
	if a.Mode() == adapter.Passive {
		return adapter.Spec{Seed: host}
	}
	return adapter.Spec{Seed: seedURL, ProxyURL: "planned"}
}

func activeTasks(tools []adapter.Adapter, seed, seedURL string) []model.Task {
	var out []model.Task
	for _, a := range tools {
		if a.Mode() == adapter.Active && a.Validate(planSpec(a, seedURL, "")) == nil {
			out = append(out, model.Task{Tool: a.Name(), Seed: seed})
		}
	}
	return out
}

// pickSeeds chooses starting points for one origin: every URL when there are
// few, otherwise the root (when in scope) and the first URLs in sorted order.
func pickSeeds(p *scope.Policy, origin string, urls []string) []string {
	slices.Sort(urls)
	if len(urls) <= maxSeedsPerOrigin {
		return urls
	}
	var out []string
	if root, err := urlx.Parse(origin + "/"); err == nil && p.CheckURL(root).Allowed {
		out = append(out, root.Normalized)
	}
	for _, u := range urls {
		if len(out) == maxSeedsPerOrigin {
			break
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// newGate builds the network gate for a job. The job must satisfy both the
// scope it was created with and the current one.
func (e *Engine) newGate(ctx context.Context, job model.Job, set settings) (*proxy.Gate, []*scope.Policy, error) {
	pinned, _, err := LoadPolicy(ctx, e.Store, job.ProgramID, job.ScopeRevision)
	if err != nil {
		return nil, nil, err
	}
	current, _, err := LoadPolicy(ctx, e.Store, job.ProgramID, 0)
	if err != nil {
		return nil, nil, err
	}
	program := e.Program(job.Program)
	headers, err := program.ExpandHeaders(e.Getenv)
	if err != nil {
		return nil, nil, fmt.Errorf("program %s: %w", job.Program, err)
	}
	policies := []*scope.Policy{pinned, current}
	gate, err := proxy.NewGate(proxy.GateConfig{Policies: policies, Resolve: set.Resolve, Headers: headers,
		RatePerHost: set.Profile.RatePerHost, RateTotal: set.Profile.RateTotal, MaxRequestsPerHost: set.Profile.MaxRequestsPerHost,
		AllowWrites: program.AllowWriteMethods})
	return gate, policies, err
}
