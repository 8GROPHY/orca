package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// execution is the in-memory state of one running job.
type execution struct {
	*Engine
	job      model.Job
	profile  config.Profile
	gate     *proxy.Gate
	policies []*scope.Policy
	tools    []adapter.Adapter
	pages    pages

	progressMu sync.Mutex

	probeMu sync.Mutex
	probes  map[string]*probe

	nameless map[string]bool // hosts without an address; only loop uses it
}

type probe struct {
	mu     sync.Mutex
	url    string
	err    error // outcome of the latest failed round
	rounds int   // failed rounds so far
}

// Run executes a pending, paused or interrupted job until it finishes, the
// context ends (the job is paused) or it is cancelled. Resuming a failed or
// partially completed job retries its failed tasks.
func (e *Engine) Run(ctx context.Context, job model.Job) (model.JobState, error) {
	if job.State == model.JobCompleted || job.State == model.JobCancelled {
		return job.State, fmt.Errorf("run %s is %s: %w", job.ID, job.State, ErrFinished)
	}
	var set settings
	if err := json.Unmarshal(job.Settings, &set); err != nil {
		return job.State, fmt.Errorf("run %s has invalid settings: %w", job.ID, err)
	}
	// Ceilings may have been lowered since the job was created.
	profile := set.Profile.Capped(e.Program(job.Program))
	set.Profile = profile
	tools, err := resolveTools(profile.Tools)
	if err != nil {
		return job.State, err
	}
	gate, policies, err := e.newGate(ctx, job, set)
	if err != nil {
		return job.State, err
	}
	defer func() {
		if err := gate.Close(); err != nil {
			e.Log.Warn("temporary file of the run", "error", err)
		}
	}()

	ttl := e.leaseTTL
	if ttl == 0 {
		ttl = defaultLeaseTTL
	}
	owner := rand.Text()
	if err := e.Store.AcquireJob(ctx, job.Seq, owner, ttl); err != nil {
		return job.State, fmt.Errorf("run %s: %w", job.ID, err)
	}
	if _, err := e.Store.RequeueTasks(ctx, job.Seq, job.State.Finished()); err != nil {
		return job.State, err
	}
	// The request budget covers the whole run, not each time it is resumed.
	tasks, err := e.Store.Tasks(ctx, job.Seq)
	if err != nil {
		return job.State, err
	}
	for _, t := range tasks {
		gate.Used(t.Host(), t.Stats.Requests)
	}

	runCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var hb sync.WaitGroup
	hb.Go(func() { e.heartbeat(runCtx, stop, job.Seq, owner, ttl) })

	x := &execution{Engine: e, job: job, profile: profile, gate: gate, policies: policies, tools: tools, probes: map[string]*probe{},
		pages: newPages(), nameless: map[string]bool{}}
	loopErr := x.loop(runCtx)
	cause := context.Cause(runCtx)
	stop(nil)
	hb.Wait()

	// The caller's context may be over; closing the job must still work.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	state, err := x.conclude(fctx, cause, loopErr)
	if errors.Is(cause, store.ErrLease) {
		return state, fmt.Errorf("run %s: %w", job.ID, cause) // another process owns it now
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	return state, errors.Join(err,
		e.Store.FinishJob(fctx, job.Seq, owner, state, text),
		e.Store.Audit(fctx, job.ID, "job_"+string(state), text))
}

func (x *execution) conclude(ctx context.Context, cause, loopErr error) (model.JobState, error) {
	switch {
	case errors.Is(cause, store.ErrLease):
		return model.JobRunning, cause
	case errors.Is(cause, errCancelled):
		return model.JobCancelled, x.Store.CancelTasks(ctx, x.job.Seq)
	case cause != nil: // interrupted
		_, err := x.Store.RequeueTasks(ctx, x.job.Seq, false)
		return model.JobPaused, err
	case loopErr != nil:
		_, err := x.Store.RequeueTasks(ctx, x.job.Seq, false)
		return model.JobPaused, errors.Join(loopErr, err)
	}
	st, err := x.Store.Stats(ctx, x.job.Seq)
	if err != nil {
		return model.JobPaused, err
	}
	done, failed := st.TasksByState[string(model.TaskCompleted)], st.TasksByState[string(model.TaskFailed)]
	switch {
	case done == 0:
		return model.JobFailed, nil
	case failed > 0 || st.TimedOut > 0:
		return model.JobPartial, nil
	}
	return model.JobCompleted, nil
}

func (e *Engine) heartbeat(ctx context.Context, stop context.CancelCauseFunc, seq int64, owner string, ttl time.Duration) {
	tick := time.NewTicker(ttl / 6)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cancel, err := e.Store.RenewJob(ctx, seq, owner, ttl)
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, store.ErrLease):
			stop(store.ErrLease)
			return
		case err != nil:
			e.Log.Warn("lease renewal failed", "error", err)
			if time.Since(last) > ttl/2 {
				stop(fmt.Errorf("could not renew the job lease: %w", err))
				return
			}
		case cancel:
			stop(errCancelled)
			return
		default:
			last = time.Now()
		}
	}
}

// maxAhead is how many crawl tasks may look at the same time whether their host
// answers, besides the tasks that have a slot. That takes no more than a
// connection, but up to half a minute for a host that does not answer. In a
// long list of subdomains many do not.
const maxAhead = 16

// lane is a group of tasks that do not hold up other groups.
type lane struct {
	tools []string      // of the tasks; nil means all
	slots chan struct{} // one for each program that may run at the same time

	// Only loop uses these.
	busy int // tasks that have a slot or want one
	away int // tasks that look whether their host answers
}

// event tells loop what a task does.
type event struct {
	lane *lane
	kind int
	err  error // of taskDone
}

const (
	taskAway = iota // it needs no slot for now
	taskBack        // it wants a slot again
	taskDone
)

// lanes separates the tools that contact targets from those that ask archives
// and other sources. Each of the latter mostly waits for third parties, so it
// runs beside the crawlers, one task at a time, unless the researcher wants one
// program at a time.
func (x *execution) lanes() []*lane {
	crawl := &lane{tools: []string{adapter.Builtin}, slots: make(chan struct{}, x.Workers)}
	out := []*lane{crawl}
	for _, a := range x.tools {
		if a.Mode() == adapter.Active {
			crawl.tools = append(crawl.tools, a.Name())
		} else {
			out = append(out, &lane{tools: []string{a.Name()}, slots: make(chan struct{}, 1)})
		}
	}
	if x.Workers == 1 || len(out) == 1 {
		crawl.tools = nil
		return out[:1]
	}
	return out
}

// loop schedules tasks onto a bounded number of goroutines, wave by wave.
func (x *execution) loop(ctx context.Context) error {
	events := make(chan event)
	lanes := x.lanes()
	running := 0
	var firstErr error
	for {
		var wait time.Duration // until the first retry
		started := false
		for _, l := range lanes {
			if firstErr != nil || ctx.Err() != nil || l.busy >= cap(l.slots) || l.away >= maxAhead {
				continue
			}
			t, w, err := x.Store.ClaimTask(ctx, x.job.Seq, l.tools...)
			switch {
			case err != nil:
				if ctx.Err() == nil {
					firstErr = err
				}
			case t != nil:
				started = true
				l.busy++
				running++
				tell := func(kind int, err error) { events <- event{l, kind, err} }
				go func() { tell(taskDone, x.runTask(ctx, *t, l.slots, tell)) }()
			case w > 0 && (wait == 0 || w < wait):
				wait = w
			}
		}
		if started {
			continue
		}
		if running == 0 && (firstErr != nil || ctx.Err() != nil) {
			return firstErr
		}
		if running == 0 && wait == 0 {
			more, err := x.expand(ctx)
			if err == nil && more {
				continue
			}
			if ctx.Err() != nil {
				err = nil
			}
			return err
		}
		var timer <-chan time.Time
		if wait > 0 {
			timer = time.After(wait)
		}
		var stopped <-chan struct{}
		if running == 0 {
			stopped = ctx.Done() // otherwise wait for tasks to drain
		}
		select {
		case e := <-events:
			switch e.kind {
			case taskAway:
				e.lane.busy--
				e.lane.away++
			case taskBack:
				e.lane.busy++
				e.lane.away--
			case taskDone:
				e.lane.busy--
				running--
				if e.err != nil && firstErr == nil {
					firstErr = e.err
				}
			}
		case <-timer:
		case <-stopped:
		}
	}
}

// expand schedules what the finished wave discovered: first new in-scope
// hosts, then links to known hosts that no crawl of those hosts has opened,
// then source maps, and last the endpoints that nothing has opened and the
// addresses that code only partly shows.
func (x *execution) expand(ctx context.Context) (bool, error) {
	for _, next := range []func(context.Context) (bool, error){x.expandHosts, x.followLinks, x.openSourceMaps, x.probeEndpoints, x.tryGuesses} {
		if more, err := next(ctx); more || err != nil {
			return more, err
		}
	}
	return false, nil
}

// maxURLsPerTask bounds how much work one timeout or retry affects.
const maxURLsPerTask = 100

// Opening these cannot reveal links.
var staticExtensions = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true, "ico": true, "bmp": true, "avif": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true, "css": true, "mp3": true, "mp4": true, "webm": true,
	"avi": true, "mov": true, "pdf": true, "zip": true, "gz": true, "tar": true, "rar": true, "7z": true, "exe": true, "dmg": true, "iso": true,
}

func (x *execution) followLinks(ctx context.Context) (bool, error) {
	used, err := x.Store.CountFollowed(ctx, x.job.Seq, "")
	if err != nil || used >= x.profile.FollowURLs {
		return false, err
	}
	candidates, err := x.Store.CandidateURLs(ctx, x.job.Seq)
	if err != nil {
		return false, err
	}
	var tasks []model.Task
	var group []string
	host := ""
	flush := func() {
		if len(group) == 0 {
			return
		}
		for _, t := range activeTasks(x.tools, group[0], group[0]) {
			t.URLs = group
			tasks = append(tasks, t)
		}
		group = nil
	}
	for _, raw := range candidates {
		if used >= x.profile.FollowURLs {
			break
		}
		u, err := urlx.Parse(raw)
		if err != nil {
			return false, fmt.Errorf("stored URL is corrupt: %w", err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || staticExtensions[u.Extension()] || !x.gate.Check(u).Allowed {
			continue
		}
		if u.Host != host || len(group) == maxURLsPerTask {
			flush()
			host = u.Host
		}
		group = append(group, raw)
		used++
	}
	flush()
	if len(tasks) == 0 {
		return false, nil
	}
	x.Log.Info("opening links found on other hosts", "tasks", len(tasks))
	return true, x.Store.AddTasks(ctx, x.job.Seq, nil, tasks)
}

func (x *execution) expandHosts(ctx context.Context) (bool, error) {
	used, err := x.Store.CountExpanded(ctx, x.job.Seq)
	if err != nil || used >= x.profile.ExpandHosts {
		return false, err
	}
	var active []string
	for _, a := range x.tools {
		if a.Mode() == adapter.Active {
			active = append(active, a.Name())
		}
	}
	if len(active) == 0 {
		return false, nil
	}
	hosts, err := x.Store.CandidateHosts(ctx, x.job.Seq, append(active, adapter.Builtin))
	if err != nil {
		return false, err
	}
	hosts = slices.DeleteFunc(hosts, func(h string) bool {
		return x.nameless[h] || !x.checkHost(h).Allowed || len(activeTasks(x.tools, h, "https://"+h+"/")) == 0
	})
	if hosts, err = x.existing(ctx, hosts, x.profile.ExpandHosts-used); err != nil {
		return false, err
	}
	var targets []model.Target
	var tasks []model.Task
	for _, h := range hosts {
		ts := activeTasks(x.tools, h, "https://"+h+"/")
		targets = append(targets, model.Target{Original: h, Kind: target.KindDiscovered, Value: h, Host: h, Accepted: true, Reason: "discovered in scope"})
		tasks = append(tasks, ts...)
	}
	if len(tasks) == 0 {
		return false, nil
	}
	x.Log.Info("scheduling discovered hosts", "hosts", len(targets), "tasks", len(tasks))
	return true, x.Store.AddTasks(ctx, x.job.Seq, targets, tasks)
}

func (x *execution) checkHost(h string) scope.Decision {
	var d scope.Decision
	for _, p := range x.policies {
		if d = p.CheckHost(h); !d.Allowed {
			return d
		}
	}
	return d
}

func (e *Engine) backoff(attempt int) time.Duration {
	base := e.backoffBase
	if base == 0 {
		base = defaultBackoff
	}
	d := time.Duration(math.Min(float64(base)*math.Pow(2, float64(attempt-1)), float64(maxBackoff)))
	return d + time.Duration(mrand.Int64N(int64(d)/4+1)) // jitter
}
