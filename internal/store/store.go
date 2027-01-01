// Package store defines ORCA's persistence interface and its SQLite
// implementation. No other package contains SQL.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Errors callers can test for.
var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrBusy     = errors.New("job is running in another process")
	ErrLease    = errors.New("job lease lost")
)

// Filter selects hosts of a run. Empty fields match everything.
type Filter struct {
	Domain string `json:"domain,omitempty"` // registered domain
	Host   string `json:"host,omitempty"`
}

// Selects reports whether the filter matches a host.
func (f Filter) Selects(host string) bool {
	return (f.Host == "" || f.Host == host) && (f.Domain == "" || f.Domain == urlx.RegisteredDomain(host))
}

// Store is the persistence boundary. All writes are idempotent or guarded by
// a unique key, so repeating one after a crash is safe.
type Store interface {
	Close() error

	CreateProgram(ctx context.Context, name string) (model.Program, error)
	Program(ctx context.Context, name string) (model.Program, error)
	Programs(ctx context.Context) ([]model.Program, error)
	// SetScope stores rules as a new revision unless they equal the current one.
	SetScope(ctx context.Context, programID int64, rules []model.ScopeRule) (int, error)
	// Scope returns a revision, or the current one when revision is 0.
	Scope(ctx context.Context, programID int64, revision int) (model.ScopeRevision, error)
	// ScopeRevisions returns all revisions, oldest first.
	ScopeRevisions(ctx context.Context, programID int64) ([]model.ScopeRevision, error)

	CreateJob(ctx context.Context, job *model.Job, targets []model.Target, tasks []model.Task, seeds model.Batch) error
	// SetOutput changes where and how a job writes its results.
	SetOutput(ctx context.Context, jobSeq int64, out model.JobOutput) error
	// Job returns a job. One that was running when its process died is paused.
	Job(ctx context.Context, id string) (model.Job, error)
	Jobs(ctx context.Context, program string, limit int) ([]model.Job, error)
	Targets(ctx context.Context, jobSeq int64) ([]model.Target, error)
	Tasks(ctx context.Context, jobSeq int64) ([]model.Task, error)

	// AcquireJob marks a job running and takes its lease.
	AcquireJob(ctx context.Context, jobSeq int64, owner string, ttl time.Duration) error
	// RenewJob extends the lease and reports whether cancellation was requested.
	RenewJob(ctx context.Context, jobSeq int64, owner string, ttl time.Duration) (cancel bool, err error)
	// FinishJob records a state and releases the lease.
	FinishJob(ctx context.Context, jobSeq int64, owner string, state model.JobState, errText string) error
	// CancelJob cancels an idle job at once and asks a running one to stop.
	CancelJob(ctx context.Context, jobSeq int64) (model.JobState, error)
	// DeleteJob removes a job and its results. The program still knows when it
	// saw a URL for the first time. A running job is not deleted.
	DeleteJob(ctx context.Context, jobSeq int64) error
	// RequeueTasks makes unfinished (and optionally failed or skipped) tasks
	// claimable.
	RequeueTasks(ctx context.Context, jobSeq int64, failed bool) (int64, error)
	CancelTasks(ctx context.Context, jobSeq int64) error

	// ClaimTask atomically claims the next due task, of the given tools or of
	// any. With none due it returns nil and the time until the next retry, or 0
	// when nothing is left.
	ClaimTask(ctx context.Context, jobSeq int64, tools ...string) (*model.Task, time.Duration, error)
	// FinishTask records the outcome. notBefore applies to retrying tasks.
	FinishTask(ctx context.Context, task model.Task, notBefore time.Time) error
	// AddTasks adds discovered targets and tasks, ignoring existing ones.
	AddTasks(ctx context.Context, jobSeq int64, targets []model.Target, tasks []model.Task) error

	Ingest(ctx context.Context, jobSeq, programID int64, b model.Batch) error
	// CandidateHosts lists discovered hosts that are not yet targets, best
	// first. It includes hosts that only external sources know.
	CandidateHosts(ctx context.Context, jobSeq int64, activeTools []string) ([]string, error)
	// CandidateURLs lists in-scope URLs that were linked from another host and
	// not opened yet, ordered by host and URL.
	CandidateURLs(ctx context.Context, jobSeq int64) ([]string, error)
	// UnopenedURLs lists one URL of every in-scope endpoint that was found, by
	// the given source or by any, and never opened. It leaves out endpoints
	// that are only known to take other methods than GET.
	UnopenedURLs(ctx context.Context, jobSeq int64, source string) ([]string, error)
	// CountFollowed returns how many URLs were already scheduled for tasks with
	// this purpose. It is empty for the crawlers.
	CountFollowed(ctx context.Context, jobSeq int64, purpose string) (int, error)
	// CountExpanded returns how many discovered hosts were already scheduled.
	CountExpanded(ctx context.Context, jobSeq int64) (int, error)

	// EachURL streams a run's canonical URLs ordered by registered domain,
	// host, endpoint and normalized URL.
	EachURL(ctx context.Context, jobSeq int64, f Filter, fn func(model.URLRecord) error) error
	// ContentMatches lists the pages of a run whose content matched a pattern,
	// in the order of EachURL. It includes pages that a crawler opened without
	// reporting them.
	ContentMatches(ctx context.Context, jobSeq int64, f Filter) ([]model.PageMatches, error)
	// Routes lists what was read from scripts, forms and API descriptions,
	// ordered by host, target and method. The filter applies to the page and to
	// the host of the route.
	Routes(ctx context.Context, jobSeq int64, f Filter) ([]model.Route, error)
	// EachAsset streams what external sources know, ordered by host, address and
	// port. A host without an address and a port stands for its name alone.
	EachAsset(ctx context.Context, jobSeq int64, f Filter, fn func(model.Asset) error) error
	// CommonAnswers lists the successful responses that many endpoints of a
	// host share.
	CommonAnswers(ctx context.Context, jobSeq int64) ([]model.CommonAnswer, error)
	// KnownBefore reports whether the program had seen a URL of an endpoint
	// before a point in time.
	KnownBefore(ctx context.Context, programID int64, endpoint string, t time.Time) (bool, error)
	EachRejected(ctx context.Context, jobSeq int64, fn func(model.Rejected) error) error
	Stats(ctx context.Context, jobSeq int64) (model.JobStats, error)
	// URLsByHost counts a run's unique URLs per host.
	URLsByHost(ctx context.Context, jobSeq int64) (map[string]int64, error)

	Audit(ctx context.Context, jobID, event, detail string) error
	// AuditEvents lists the latest events, newest first. An empty jobID
	// selects all.
	AuditEvents(ctx context.Context, jobID string, limit int) ([]model.AuditEvent, error)
}
