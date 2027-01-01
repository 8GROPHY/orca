// Package export renders a run's canonical dataset as files. It reads only
// from the store and never merges tool output, so flat and tree layouts hold
// the same data and repeated exports are byte-identical.
package export

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// ErrExists is returned instead of replacing an earlier export.
var ErrExists = errors.New("results directory already exists; use --force to replace it")

// Options selects what to export and how.
type Options struct {
	Dir            string
	Layout         string
	Formats        []string
	Report         []string // formats of the security report; empty for none
	ByTool         bool
	Filter         intel.Filter
	Scorer         *intel.Scorer // nil means the default weights
	IncludeSecrets bool
	Force          bool
}

type manifest struct {
	Schema        int              `json:"schema"`
	Program       string           `json:"program"`
	Run           string           `json:"run"`
	State         model.JobState   `json:"state"`
	Complete      bool             `json:"complete"`
	Note          string           `json:"note,omitempty"`
	ScopeRevision int              `json:"scope_revision"`
	Normalization string           `json:"normalization"`
	Profile       string           `json:"profile"`
	Settings      json.RawMessage  `json:"settings"`
	CreatedAt     string           `json:"created_at"`
	StartedAt     string           `json:"started_at,omitempty"`
	FinishedAt    string           `json:"finished_at,omitempty"`
	Layout        string           `json:"layout"`
	Formats       []string         `json:"formats"`
	Report        []string         `json:"report,omitempty"`
	Filter        intel.Filter     `json:"filter"`
	Redacted      bool             `json:"redacted"`
	Tools         []manifestTool   `json:"tools"`
	Targets       []manifestTarget `json:"targets"`
	Files         []manifestFile   `json:"files"`
}

type manifestTool struct {
	Tool     string `json:"tool"`
	Versions string `json:"versions"`
}

type manifestTarget struct {
	Original string `json:"original"`
	Kind     string `json:"kind"`
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
}

type manifestFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type summary struct {
	Program  string          `json:"program"`
	Run      string          `json:"run"`
	State    model.JobState  `json:"state"`
	Complete bool            `json:"complete"`
	Totals   model.JobStats  `json:"run_totals"`
	Exported int64           `json:"exported_urls"`
	Domains  []domainSummary `json:"domains"`
}

type domainSummary struct {
	Domain string        `json:"domain"`
	URLs   int64         `json:"urls"`
	Hosts  []hostSummary `json:"hosts"`
}

type hostSummary struct {
	Host string `json:"host"`
	URLs int64  `json:"urls"`
}

// Write exports a run and returns its directory.
func Write(ctx context.Context, s store.Store, job model.Job, o Options) (string, error) {
	dir, _, err := WriteReport(ctx, s, job, o)
	return dir, err
}

// WriteReport is Write that also returns the totals of the security report.
// They are zero when o asks for no report.
func WriteReport(ctx context.Context, s store.Store, job model.Job, o Options) (dir string, totals report.Totals, err error) {
	w := &writer{o: o}
	dir, err = w.export(ctx, s, job)
	return dir, w.totals, err
}

func (w *writer) export(ctx context.Context, s store.Store, job model.Job) (dir string, err error) {
	o := w.o
	if o.Formats, err = ParseFormats(o.Formats); err != nil {
		return "", err
	}
	if o.Report, err = ParseReportFormats(o.Report); err != nil {
		return "", err
	}
	if len(o.Formats) == 0 {
		o.Formats = DefaultFormats
	}
	if o.Layout != config.LayoutFlat && o.Layout != config.LayoutTree {
		return "", fmt.Errorf("unknown layout %q", o.Layout)
	}
	if err := config.ValidName(job.Program); err != nil {
		return "", err
	}
	if err := config.ValidName(job.ID); err != nil {
		return "", err
	}
	parent := filepath.Join(o.Dir, job.Program)
	final := filepath.Join(parent, job.ID)
	replace, err := mayReplace(final, job.ID, o.Force)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(parent, ".orca-staging-")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(staging)) }()

	w.o, w.root, w.spool = o, filepath.Join(staging, "out"), filepath.Join(staging, "spool")
	for _, d := range []string{w.root, w.spool} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return "", err
		}
	}
	defer func() { // before the staging directory is removed
		if w.report != nil {
			err = errors.Join(err, w.report.Close())
		}
	}()
	if err := w.run(ctx, s, job); err != nil {
		return "", err
	}
	if err := w.finish(ctx, s, job); err != nil {
		return "", err
	}
	if replace {
		if err := os.Rename(final, filepath.Join(staging, "old")); err != nil {
			return "", err
		}
	}
	if err := os.Rename(w.root, final); err != nil {
		if replace {
			err = errors.Join(err, os.Rename(filepath.Join(staging, "old"), final))
		}
		return "", err
	}
	return final, nil
}

// markerName is a small file that every results directory has, whatever its
// formats. It identifies the directory as ORCA's.
const markerName = ".orca-run"

type marker struct {
	Run      string         `json:"run"`
	State    model.JobState `json:"state"`
	Complete bool           `json:"complete"`
}

// readMarker reads a results directory's marker. Results written before there
// was one have the same fields in their manifest.
func readMarker(dir string) (m marker, err error) {
	data, err := os.ReadFile(filepath.Join(dir, markerName))
	if errors.Is(err, fs.ErrNotExist) {
		data, err = os.ReadFile(filepath.Join(dir, "manifest.json"))
	}
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(data, &m)
}

// mayReplace allows replacing a directory only with force, or when it is an
// incomplete export of the same run, as after resuming.
func mayReplace(dir, run string, force bool) (bool, error) {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	m, err := readMarker(dir)
	if err != nil || m.Run != run {
		return false, fmt.Errorf("%s is not an export of %s; refusing to replace it", dir, run)
	}
	if force || !m.Complete {
		return true, nil
	}
	return false, fmt.Errorf("%s: %w", dir, ErrExists)
}

// writer streams one ordered pass over the dataset into all levels at once.
type writer struct {
	o     Options
	root  string
	spool string

	all, domain, host *level
	byTool            map[string]*file
	domainName        string
	hostName          string
	hostDir           string
	tree              *pathTree
	domains           []domainSummary
	total             int64
	trees             []treeRef

	report *report.Collector // nil without a report
	totals report.Totals
}

func (w *writer) run(ctx context.Context, s store.Store, job model.Job) error {
	allDir := w.root
	if w.o.Layout == config.LayoutTree {
		allDir = filepath.Join(w.root, "_all")
	}
	var err error
	if w.all, err = newLevel(allDir, w.o); err != nil {
		return err
	}
	if len(w.o.Report) > 0 {
		if w.report, err = report.NewCollector(w.root, w.spool, w.o.Report, w.o.IncludeSecrets); err != nil {
			return errors.Join(err, w.all.close())
		}
	}
	in := intel.Reader{Store: s, Job: job, Filter: w.o.Filter, Scorer: w.o.Scorer}
	err = intel.EachPrepared(ctx, &in, func(r model.URLRecord) prepared {
		rec, err := newRecord(r, !w.o.IncludeSecrets, w.o.Formats)
		return prepared{rec, err}
	}, w.add, w.endpoint)
	if err := errors.Join(err, w.closeHost(), w.closeDomain(), w.all.close()); err != nil {
		return err
	}
	if err := w.routes(ctx, s, job, allDir); err != nil {
		return err
	}
	if err := w.assets(ctx, s, job); err != nil {
		return err
	}
	return w.writeTrees(job.Program+"/"+job.ID, allDir)
}

// prepared is a record or why there is none.
type prepared struct {
	*record
	err error
}

func (w *writer) add(r model.URLRecord, rec prepared) error {
	if rec.err != nil {
		return rec.err
	}
	if r.RegisteredDomain != w.domainName || r.URL.Host != w.hostName {
		if err := w.closeHost(); err != nil {
			return err
		}
	}
	if r.RegisteredDomain != w.domainName {
		if err := w.closeDomain(); err != nil {
			return err
		}
		if err := w.openDomain(r.RegisteredDomain); err != nil {
			return err
		}
	}
	if w.hostName == "" {
		if err := w.openHost(r.URL.Host); err != nil {
			return err
		}
	}
	w.total++
	d := &w.domains[len(w.domains)-1]
	d.URLs++
	d.Hosts[len(d.Hosts)-1].URLs++
	w.tree.add(r.URL)
	for _, l := range w.levels() {
		if err := l.add(rec.record); err != nil {
			return err
		}
	}
	if w.o.Layout == config.LayoutTree && w.o.ByTool && slices.Contains(w.o.Formats, "txt") {
		for _, tool := range r.Tools {
			f := w.byTool[tool]
			if f == nil {
				var err error
				if f, err = create(filepath.Join(w.hostDir, "by-tool", safeName(tool)+".txt")); err != nil {
					return err
				}
				w.byTool[tool] = f
			}
			if err := f.uniqueLine(rec.line.key, rec.URL); err != nil {
				return err
			}
		}
	}
	return nil
}

// levels returns the open levels.
func (w *writer) levels() []*level {
	var out []*level
	for _, l := range []*level{w.all, w.domain, w.host} {
		if l != nil {
			out = append(out, l)
		}
	}
	return out
}

// endpoint adds an endpoint after the last of its URLs.
func (w *writer) endpoint(e *intel.Endpoint) error {
	if e.Reported {
		rec := NewEndpoint(e, !w.o.IncludeSecrets)
		encoded, err := newLine(w.o.Formats, rec, "", "", rec.cells)
		if err != nil {
			return err
		}
		for _, l := range w.levels() {
			if err := l.addEndpoint(rec, encoded); err != nil {
				return err
			}
		}
	}
	if w.report == nil {
		return nil
	}
	return w.report.Add(e)
}

var routeColumns = []string{"method", "target", "host", "params", "source", "file", "line", "found_on"}

// routes writes what scripts, forms and API descriptions name. A filter for
// URLs says nothing about routes, so they are left out then.
func (w *writer) routes(ctx context.Context, s store.Store, job model.Job, dir string) error {
	if w.o.Filter.ByURL() {
		return nil
	}
	routes, err := s.Routes(ctx, job.Seq, w.o.Filter.Filter)
	if err != nil {
		return err
	}
	if w.report != nil {
		w.report.AddRoutes(routes)
	}
	l, err := newList(dir, "routes", w.o.Formats, routeColumns)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range routes {
		if !w.o.IncludeSecrets {
			r.Target, r.Page = analyze.Display(r.Target), analyze.Display(r.Page)
		}
		// The same route on several pages is one line of text.
		errs = append(errs, l.add(r, "", strings.TrimSpace(r.Method+" "+r.Target), func() []string {
			return []string{r.Method, r.Target, r.Host, strings.Join(r.Params, " "), r.Source, r.File, strconv.Itoa(r.Line), r.Page}
		}))
	}
	return errors.Join(append(errs, l.close())...)
}

var assetColumns = []string{"host", "address", "port", "detail", "sources", "in_scope", "reason"}

// assets writes what external sources know, and the names of all hosts in
// scope. A filter for URLs says nothing about them, and a run that asked no
// source has none.
func (w *writer) assets(ctx context.Context, s store.Store, job model.Job) error {
	tasks, err := s.Tasks(ctx, job.Seq)
	if err != nil {
		return err
	}
	if w.o.Filter.ByURL() || !slices.ContainsFunc(tasks, func(t model.Task) bool { return t.Tool == adapter.OSINT }) {
		return nil
	}
	l, err := newList(w.root, "assets", w.o.Formats, assetColumns)
	if err != nil {
		return err
	}
	var errs []error
	if l.txt != nil {
		_, err := l.txt.w.WriteString("# host\taddress\tport\tsources\tdetail\n")
		errs = append(errs, err)
	}
	errs = append(errs, s.EachAsset(ctx, job.Seq, w.o.Filter.Filter, func(a model.Asset) error {
		port := ""
		if a.Port > 0 {
			port = strconv.Itoa(a.Port)
		}
		detail := a.Detail
		if !a.InScope {
			detail = strings.TrimSpace(detail + " (out of scope)")
		}
		text := strings.TrimRight(strings.Join([]string{a.Host, a.Address, port, strings.Join(a.Sources, " "), detail}, "\t"), "\t")
		return l.add(a, "", text, func() []string {
			return []string{a.Host, a.Address, port, a.Detail, strings.Join(a.Sources, " "), strconv.FormatBool(a.InScope), a.Reason}
		})
	}), l.close())
	if err := errors.Join(errs...); err != nil || !slices.Contains(w.o.Formats, "txt") {
		return err
	}
	names, err := Names(ctx, s, job, w.o.Filter.Filter)
	if err != nil {
		return err
	}
	f, err := create(filepath.Join(w.root, "subdomains.txt"))
	if err != nil {
		return err
	}
	for _, n := range names {
		fmt.Fprintln(f.w, n)
	}
	return f.close() // reports an earlier write error too
}

// Names returns every hostname in scope that a run knows of, sorted.
func Names(ctx context.Context, s store.Store, job model.Job, filter store.Filter) ([]string, error) {
	urls, err := s.URLsByHost(ctx, job.Seq)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for h := range urls {
		names[h] = filter.Selects(h)
	}
	err = s.EachAsset(ctx, job.Seq, filter, func(a model.Asset) error {
		names[a.Host] = names[a.Host] || a.InScope
		return nil
	})
	maps.DeleteFunc(names, func(_ string, keep bool) bool { return !keep })
	return slices.Sorted(maps.Keys(names)), err
}

func (w *writer) openDomain(name string) (err error) {
	w.domainName = name
	w.domains = append(w.domains, domainSummary{Domain: name})
	if w.o.Layout == config.LayoutTree {
		w.domain, err = newLevel(filepath.Join(w.root, safeName(name), "_all"), w.o)
	}
	return err
}

func (w *writer) openHost(name string) (err error) {
	w.hostName = name
	w.tree = newPathTree(name)
	w.byTool = map[string]*file{}
	d := &w.domains[len(w.domains)-1]
	d.Hosts = append(d.Hosts, hostSummary{Host: name})
	if w.o.Layout == config.LayoutTree {
		w.hostDir = filepath.Join(w.root, safeName(w.domainName), safeName(name))
		w.host, err = newLevel(w.hostDir, w.o)
	}
	return err
}

func (w *writer) closeHost() error {
	if w.hostName == "" {
		return nil
	}
	var errs []error
	for _, f := range w.byTool {
		errs = append(errs, f.close())
	}
	if w.host != nil {
		errs = append(errs, w.host.close())
	}
	ref := treeRef{domain: w.domainName, file: filepath.Join(w.spool, fmt.Sprint(len(w.trees)))}
	errs = append(errs, w.tree.spool(ref.file))
	if w.host != nil {
		errs = append(errs, w.emitTree(w.hostDir, "", "", []treeRef{ref}))
	}
	w.trees = append(w.trees, ref)
	w.hostName, w.host, w.tree, w.byTool = "", nil, nil, nil
	return errors.Join(errs...)
}

func (w *writer) closeDomain() error {
	if w.domain == nil {
		return nil
	}
	err := w.domain.close()
	w.domain = nil
	return err
}

// finish writes the files that describe the run as a whole.
func (w *writer) finish(ctx context.Context, s store.Store, job model.Job) error {
	oos, err := newList(w.root, "out-of-scope", w.o.Formats, []string{"url", "tool", "reason"})
	if err != nil {
		return err
	}
	err = s.EachRejected(ctx, job.Seq, func(r model.Rejected) error {
		if !w.o.IncludeSecrets {
			r.URL = urlx.Redact(r.URL)
		}
		return oos.add(r, r.URL, r.URL, func() []string { return []string{r.URL, r.Tool, r.Reason} })
	})
	if err := errors.Join(err, oos.close()); err != nil {
		return err
	}
	hosts, err := Hosts(ctx, s, job)
	if err != nil {
		return err
	}
	hf, err := newList(w.root, "hosts", w.o.Formats, hostColumns)
	if err != nil {
		return err
	}
	var errs []error
	if hf.txt != nil {
		_, err := hf.txt.w.WriteString("# host\tstatus\turls\tdetail\n")
		errs = append(errs, err)
	}
	for _, h := range hosts {
		errs = append(errs, hf.add(h, h.Host, h.line(), h.cells))
	}
	if err := errors.Join(append(errs, hf.close())...); err != nil {
		return err
	}
	st, err := s.Stats(ctx, job.Seq)
	if err != nil {
		return err
	}
	m, err := w.manifest(ctx, s, job)
	if err != nil {
		return err
	}
	if w.report != nil {
		if err := w.writeReport(m, st, job, hosts); err != nil {
			return err
		}
	}
	if slices.Contains(w.o.Formats, "txt") {
		if err := w.summaryText(m, st); err != nil {
			return err
		}
	}
	if slices.Contains(w.o.Formats, "json") {
		if err := writeJSON(filepath.Join(w.root, "summary.json"), summary{Program: job.Program, Run: job.ID, State: job.State,
			Complete: m.Complete, Totals: st, Exported: w.total, Domains: w.domains}); err != nil {
			return err
		}
		if m.Files, err = checksums(w.root); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(w.root, "manifest.json"), m); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(w.root, markerName), marker{Run: job.ID, State: job.State, Complete: m.Complete})
}

// manifest describes the run, without the list of files.
func (w *writer) manifest(ctx context.Context, s store.Store, job model.Job) (manifest, error) {
	complete := job.State == model.JobCompleted
	m := manifest{Schema: 1, Program: job.Program, Run: job.ID, State: job.State, Complete: complete, ScopeRevision: job.ScopeRevision,
		Normalization: urlx.NormalizationVersion, Profile: job.Profile, Settings: job.Settings, CreatedAt: stamp(job.CreatedAt),
		StartedAt: stamp(job.StartedAt), FinishedAt: stamp(job.FinishedAt), Layout: w.o.Layout, Formats: w.o.Formats, Report: w.o.Report,
		Filter: w.o.Filter, Redacted: !w.o.IncludeSecrets, Tools: []manifestTool{}, Targets: []manifestTarget{}}
	switch {
	case job.State == model.JobRunning || job.State == model.JobPaused || job.State == model.JobPending:
		m.Note = "The run has not finished. Continue it with: orca jobs resume " + job.ID
	case !complete:
		m.Note = "Some tasks failed, timed out or were cancelled, so results may be missing. See: orca jobs status " + job.ID
	}
	tasks, err := s.Tasks(ctx, job.Seq)
	if err != nil {
		return m, err
	}
	for _, t := range tasks { // ordered by tool
		n := len(m.Tools)
		if n == 0 || m.Tools[n-1].Tool != t.Tool {
			m.Tools = append(m.Tools, manifestTool{Tool: t.Tool, Versions: t.Stats.ToolVersion})
		} else if v := t.Stats.ToolVersion; v != "" && !slices.Contains(strings.Split(m.Tools[n-1].Versions, ", "), v) {
			m.Tools[n-1].Versions = strings.TrimPrefix(m.Tools[n-1].Versions+", "+v, ", ")
		}
	}
	targets, err := s.Targets(ctx, job.Seq)
	if err != nil {
		return m, err
	}
	for _, t := range targets {
		if !w.o.IncludeSecrets {
			t.Original = urlx.Redact(t.Original)
		}
		m.Targets = append(m.Targets, manifestTarget{t.Original, t.Kind, t.Accepted, t.Reason})
	}
	return m, nil
}

// summaryText writes summary.txt: the state of the run, its totals, and the
// targets that were skipped.
func (w *writer) summaryText(m manifest, st model.JobStats) error {
	f, err := create(filepath.Join(w.root, "summary.txt"))
	if err != nil {
		return err
	}
	fmt.Fprintf(f.w, "Program       %s\nRun           %s\nState         %s\n", m.Program, m.Run, strings.ReplaceAll(string(m.State), "_", " "))
	if m.Note != "" {
		fmt.Fprintf(f.w, "Incomplete    %s\n", m.Note)
	}
	fmt.Fprintf(f.w, "Unique URLs   %d (%d endpoints on %d hosts)\n", st.UniqueURLs, st.Endpoints, st.Hosts)
	for _, tool := range slices.Sorted(maps.Keys(st.URLsByTool)) {
		fmt.Fprintf(f.w, "  %-11s %d\n", tool, st.URLsByTool[tool])
	}
	if st.Names > st.Hosts || st.NamesOut > 0 {
		fmt.Fprintf(f.w, "Known hosts   %d in scope, %d out of scope; %d services with a port\n", st.Names, st.NamesOut, st.Services)
	}
	if w.total != st.UniqueURLs {
		fmt.Fprintf(f.w, "Written here  %d URLs, because of a filter\n", w.total)
	}
	fmt.Fprintf(f.w, "Out of scope  %d URLs recorded, not crawled\n", st.OutOfScope)
	skipped := 0
	for _, t := range m.Targets {
		if t.Accepted {
			continue
		}
		if skipped++; skipped == 1 {
			fmt.Fprint(f.w, "\nSkipped targets\n")
		}
		fmt.Fprintf(f.w, "  %q: %s\n", t.Original, t.Reason)
	}
	return f.close() // reports an earlier write error too
}

func checksums(root string) ([]manifestFile, error) {
	var out []manifestFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		out = append(out, manifestFile{Path: filepath.ToSlash(rel), Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))})
		return err
	})
	return out, err
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
