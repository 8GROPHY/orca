// Package model holds the types shared between ORCA's layers.
package model

import (
	"time"

	"github.com/8GROPHY/orca/internal/urlx"
)

// JobState is the lifecycle state of a run.
type JobState string

// Job states. See docs/SPEC.md section 8.
const (
	JobPending   JobState = "pending"
	JobRunning   JobState = "running"
	JobPaused    JobState = "paused"
	JobCompleted JobState = "completed"
	JobPartial   JobState = "partially_completed"
	JobFailed    JobState = "failed"
	JobCancelled JobState = "cancelled"
)

// Finished reports whether the state is final unless the job is resumed.
func (s JobState) Finished() bool {
	return s == JobCompleted || s == JobPartial || s == JobFailed || s == JobCancelled
}

// TaskState is the lifecycle state of a task.
type TaskState string

// Task states used by standalone mode.
const (
	TaskQueued    TaskState = "queued"
	TaskRunning   TaskState = "running"
	TaskRetrying  TaskState = "retrying"
	TaskCompleted TaskState = "completed"
	TaskFailed    TaskState = "failed"
	TaskSkipped   TaskState = "skipped" // the host has no address, so there is nothing to crawl
	TaskCancelled TaskState = "cancelled"
)

// Program is a bug bounty program.
type Program struct {
	ID        int64     `json:"-"`
	Name      string    `json:"name"`
	Revision  int       `json:"scope_revision"`
	CreatedAt time.Time `json:"created_at"`
}

// ScopeRule is the stored text form of a scope rule.
type ScopeRule struct {
	Pattern string `json:"pattern"`
	Exclude bool   `json:"exclude"`
}

// ScopeRevision is an immutable snapshot of a program's rules.
type ScopeRevision struct {
	Revision  int         `json:"revision"`
	CreatedAt time.Time   `json:"created_at"`
	Rules     []ScopeRule `json:"rules"`
}

// Job is one reconnaissance run.
type Job struct {
	Seq           int64     `json:"-"`
	ID            string    `json:"id"`
	ProgramID     int64     `json:"-"`
	Program       string    `json:"program"`
	ScopeRevision int       `json:"scope_revision"`
	State         JobState  `json:"state"`
	Profile       string    `json:"profile"`
	Settings      []byte    `json:"-"` // JSON snapshot of the effective profile
	Output        JobOutput `json:"output,omitzero"`
	CreatedAt     time.Time `json:"created_at"`
	StartedAt     time.Time `json:"started_at,omitzero"`
	FinishedAt    time.Time `json:"finished_at,omitzero"`
	LeaseUntil    time.Time `json:"-"`
	Error         string    `json:"error,omitempty"`
}

// JobOutput says where a run writes its results and what they look like, so
// that resuming the run continues them.
type JobOutput struct {
	Dir      string   `json:"dir,omitempty"` // absolute
	Layout   string   `json:"layout,omitempty"`
	Formats  []string `json:"formats,omitempty"`
	Report   []string `json:"report,omitempty"`
	NoExport bool     `json:"no_export,omitempty"` // results are only stored
}

// Target is one input after validation.
type Target struct {
	Original string `json:"original"`
	Kind     string `json:"kind"` // host, url, discovered or invalid
	Value    string `json:"value,omitempty"`
	Host     string `json:"host,omitempty"`
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
}

// Task is one tool execution against one seed.
type Task struct {
	ID         int64     `json:"id"`
	JobSeq     int64     `json:"-"`
	Tool       string    `json:"tool"`
	Seed       string    `json:"seed"`
	URLs       []string  `json:"-"`                 // all seeds of a follow-up task, starting with Seed
	Purpose    string    `json:"purpose,omitempty"` // of a task that ORCA carries out itself
	State      TaskState `json:"state"`
	Attempts   int       `json:"attempts"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Stats      TaskStats `json:"stats"`
	Error      string    `json:"error,omitempty"`
}

// Purposes of ORCA's own tasks.
const (
	PurposeSourceMap = "source-map" // read the source maps that scripts name
	PurposeProbe     = "probe"      // open endpoints that were found but never opened
	PurposeGuess     = "guess"      // see whether addresses exist whose start the code does not show
)

// Host returns the host a task works on.
func (t Task) Host() string {
	if u, err := urlx.Parse(t.Seed); err == nil {
		return u.Host
	}
	return t.Seed
}

// TaskStats describes one task's latest execution. Requests, Shared and Blocked
// count all of its executions.
type TaskStats struct {
	ToolVersion  string         `json:"tool_version,omitempty"`
	DurationMS   int64          `json:"duration_ms"`
	Lines        int64          `json:"lines"`
	Findings     int64          `json:"findings"`
	Unparsed     int64          `json:"unparsed_lines"`
	Invalid      int64          `json:"invalid_urls"`
	OutOfScope   int64          `json:"out_of_scope"`
	Requests     int64          `json:"requests"`
	Shared       int64          `json:"shared_pages,omitempty"` // that another crawler had received, so no request was needed
	Blocked      map[string]int `json:"blocked_requests,omitempty"`
	TimedOut     bool           `json:"timed_out,omitempty"`
	BudgetHit    bool           `json:"budget_exhausted,omitempty"`
	NoAnswer     bool           `json:"no_answer,omitempty"` // the target never responded
	CPUMillis    int64          `json:"cpu_ms"`
	MaxRSSKBytes int64          `json:"max_rss_kb"`
	Warnings     []string       `json:"warnings,omitempty"`
	Sources      []SourceStats  `json:"sources,omitempty"` // that the task asked
}

// SourceStats describes what one external source gave to one question.
type SourceStats struct {
	Name string `json:"name"`
	// State is answered, nothing, partial, failed or left_out.
	State      string `json:"state"`
	URLs       int64  `json:"urls"`
	Hosts      int64  `json:"hosts"`
	OnlyHere   int64  `json:"only_here"` // findings that no other source had
	Requests   int64  `json:"requests"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// SourceWrite is the source of an address that ORCA learned from a request it
// refused, because the method could change data.
const SourceWrite = "write-request"

// Discovery is one tool reporting one URL.
type Discovery struct {
	URL    urlx.URL
	Tool   string
	Source string // where the tool found it, for example "body" or "waybackarchive"
	Parent string
	Seen   time.Time
	// CrossHost marks a URL reported by a crawl of a different host. That
	// crawl never opens it, so the engine may have to.
	CrossHost bool
}

// Observation is a real HTTP response seen by the scope proxy.
type Observation struct {
	URL         urlx.URL
	Method      string
	Status      int
	ContentType string
}

// Route is an endpoint that a script, a form or an API description names. It
// was read, not requested.
type Route struct {
	// Method is an HTTP method, or QUERY, MUTATION or SUBSCRIPTION for GraphQL.
	// It is empty when the code does not say.
	Method string `json:"method,omitempty"`
	// Target is the address without its query. {name} stands for a part that is
	// only known while the code runs, also when it starts with one, as in
	// {API_URL}/users/{id}. For GraphQL it is the name of the operation.
	Target string   `json:"target"`
	Host   string   `json:"host,omitempty"` // empty when unknown
	Params []string `json:"params"`
	Source string   `json:"source"`         // such as javascript or source-map
	File   string   `json:"file,omitempty"` // original source file in a source map
	Line   int      `json:"line,omitempty"`
	Page   string   `json:"found_on"` // the URL that was read

	// URL is a complete address that could be opened, if there is one.
	URL string `json:"-"`
}

// Asset is a host that an external source knows, with an address and a port
// when the source has seen a service. Nothing was sent to it.
type Asset struct {
	Host    string `json:"host"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	Detail  string `json:"detail,omitempty"` // such as the name of the software
	InScope bool   `json:"in_scope"`
	Reason  string `json:"reason,omitempty"` // why it is not in scope
	// Source is set while storing, Sources when reading.
	Source  string   `json:"-"`
	Sources []string `json:"sources,omitempty"`
}

// Rejected is an out-of-scope URL kept for information only.
type Rejected struct {
	URL    string `json:"url"`
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// ContentState says how much of a response's content was read for patterns.
type ContentState int

// Content states. The highest one wins when a page is requested twice.
const (
	ContentNotRead    ContentState = iota // not asked for, or the body never came
	ContentUnreadable                     // compressed in a way ORCA cannot read
	ContentPartial
	ContentMedia // images, sound, video, fonts and other binary data
	ContentRead
)

// ContentMatch is a pattern found in the content of a response. Evidence never
// holds a complete credential.
type ContentMatch struct {
	Rule     string `json:"rule"`
	Evidence string `json:"evidence"`
	File     string `json:"file,omitempty"` // original source file in a source map
	Line     int    `json:"line"`
	Count    int    `json:"count"`
}

// Content is what reading one response gave.
type Content struct {
	URL     urlx.URL
	Method  string
	Status  int
	State   ContentState
	Size    int64  // decompressed
	Hash    string // of the complete body; empty when it could not be read
	Title   string // of an HTML page
	Matches []ContentMatch
	Routes  []Route
}

// PageMatches are the patterns found on one page.
type PageMatches struct {
	URL              urlx.URL
	RegisteredDomain string
	Observed         []ObservedResponse
	Matches          []ContentMatch
}

// Batch is a unit of idempotent ingestion.
type Batch struct {
	Discoveries  []Discovery
	Observations []Observation
	Rejected     []Rejected
	Assets       []Asset
	Contents     []Content // each belongs to an earlier or the same batch's observation
}

// Len returns the number of items in the batch.
func (b *Batch) Len() int {
	n := len(b.Discoveries) + len(b.Observations) + len(b.Rejected) + len(b.Assets) + len(b.Contents)
	for _, c := range b.Contents {
		n += len(c.Matches) + len(c.Routes)
	}
	return n
}

// Provenance is one deduplicated discovery event of an exported URL.
type Provenance struct {
	Tool     string `json:"tool"`
	Source   string `json:"source,omitempty"`
	Original string `json:"original"`
	Parent   string `json:"parent,omitempty"`
}

// ObservedResponse is the exported form of an Observation.
type ObservedResponse struct {
	Method      string `json:"method"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Title       string `json:"title,omitempty"`
	// Hash identifies the content: the first 16 characters of its SHA-256.
	Hash string `json:"hash,omitempty"`

	Content ContentState `json:"-"`
}

// CommonAnswer is a response that many endpoints of a host share, such as the
// page of a single-page app that answers every address.
type CommonAnswer struct {
	Host      string
	Hash      string
	Endpoints int
}

// URLRecord is a canonical URL as seen by one run.
type URLRecord struct {
	URL              urlx.URL
	RegisteredDomain string
	FirstSeen        time.Time // in the run
	LastSeen         time.Time
	KnownSince       time.Time // in any run of the program
	Tools            []string
	Provenance       []Provenance
	Observed         []ObservedResponse
}

// JobStats summarizes a run from the canonical dataset.
type JobStats struct {
	Discoveries int64            `json:"discovery_events"`
	UniqueURLs  int64            `json:"unique_urls"`
	Endpoints   int64            `json:"unique_endpoints"`
	Hosts       int64            `json:"hosts"`
	URLsByTool  map[string]int64 `json:"urls_by_tool"`
	MultiTool   int64            `json:"urls_found_by_multiple_tools"`
	OutOfScope  int64            `json:"out_of_scope_urls"`
	Routes      int64            `json:"routes"` // named by scripts, forms and API descriptions
	// Names counts hostnames in scope, also those without a URL, and NamesOut
	// the others that external sources know.
	Names        int64            `json:"known_hosts"`
	NamesOut     int64            `json:"known_hosts_out_of_scope"`
	Services     int64            `json:"known_services"` // in scope, with a port
	Requests     int64            `json:"requests"`
	Shared       int64            `json:"shared_pages"` // answers to a crawler without a request
	Blocked      map[string]int   `json:"blocked_requests"`
	TasksByState map[string]int64 `json:"tasks_by_state"`
	Retries      int64            `json:"task_retries"`
	TimedOut     int64            `json:"tasks_timed_out"`
	Warnings     int64            `json:"tasks_with_warnings"`
	BudgetHit    int64            `json:"tasks_budget_exhausted"`
	CPUMillis    int64            `json:"tool_cpu_ms"`
	MaxRSSKBytes int64            `json:"tool_max_rss_kb"`
}

// AuditEvent is one entry of the audit log. Run is empty for changes that
// belong to no run.
type AuditEvent struct {
	At     time.Time `json:"at"`
	Run    string    `json:"run,omitempty"`
	Event  string    `json:"event"`
	Detail string    `json:"detail,omitempty"`
}
