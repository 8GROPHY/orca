package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// outputFlags are shared by recon, jobs resume and results export.
type outputFlags struct {
	dir, layout string
	tree        bool
	secrets     bool
}

func (o *outputFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.dir, "output-dir", "", "directory for results (default from configuration: results)")
	f.StringVar(&o.layout, "output-layout", "", "flat or tree")
	f.BoolVar(&o.tree, "tree", false, "same as --output-layout tree")
	f.BoolVar(&o.secrets, "include-secrets", false, "write credentials and sensitive parameter values in plain text")
}

func (o *outputFlags) options(c config.Config) (export.Options, error) {
	out := export.Options{Dir: c.Output.Dir, Layout: c.Output.Layout, ByTool: c.Output.ByTool, IncludeSecrets: o.secrets}
	if o.dir != "" {
		out.Dir = o.dir
	}
	if o.layout != "" {
		out.Layout = o.layout
	}
	if o.tree {
		if o.layout == config.LayoutFlat {
			return out, usageError("--tree conflicts with --output-layout flat")
		}
		out.Layout = config.LayoutTree
	}
	if out.Layout != config.LayoutFlat && out.Layout != config.LayoutTree {
		return out, usageError("--output-layout must be flat or tree, got %q", out.Layout)
	}
	return out, nil
}

func (a *app) reconCmd() *cobra.Command {
	var (
		program, profileName string
		targets, inputs      []string
		tools                []string
		depth, workers       int
		rate                 float64
		timeout              time.Duration
		subdomains, headless bool
		noExport             bool
		of                   outputFlags
	)
	cmd := &cobra.Command{
		Use: "recon", Short: "Discover URLs and endpoints of authorized targets", Args: cobra.NoArgs,
		Example: `  orca recon --program example-program --input targets.txt --tree
  orca recon --target example.com --tools katana --include-subdomains`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			opts, err := of.options(a.cfg)
			if err != nil {
				return err
			}
			if profileName == "" {
				profileName = a.cfg.Profile
			}
			p, ok := a.cfg.Profiles[profileName]
			if !ok {
				return usageError("unknown profile %q (available: %s)", profileName, strings.Join(slices.Sorted(maps.Keys(a.cfg.Profiles)), ", "))
			}
			set := cmd.Flags().Changed
			if set("tools") {
				p.Tools = tools
			}
			if set("depth") {
				p.Depth = depth
			}
			if set("rate") {
				p.RatePerHost = rate
			}
			if set("timeout") {
				p.Timeout = config.Duration(timeout)
			}
			if set("headless") {
				p.Headless = headless
			}
			if set("workers") {
				a.cfg.Workers = workers
			}
			if err := errors.Join(p.Validate(), a.cfg.Validate()); err != nil {
				return &exitError{exitUsage, err}
			}
			runner, err := a.detect(ctx, p.Tools)
			if err != nil {
				return &exitError{exitUsage, err}
			}

			var ts []model.Target
			for _, t := range targets {
				ts = append(ts, target.Parse(t))
			}
			for _, path := range inputs {
				read, err := a.readTargets(path)
				if err != nil {
					return &exitError{exitUsage, err}
				}
				ts = append(ts, read...)
			}
			if len(ts) == 0 {
				return usageError("no targets: use --target or --input")
			}

			return a.withStore(ctx, func(s store.Store) error {
				prog, err := a.reconProgram(ctx, s, program, ts, len(inputs) > 0, subdomains)
				if err != nil {
					return err
				}
				e := a.engine(s, runner)
				job, checked, err := e.Create(ctx, engine.Request{Program: prog, ProfileName: profileName,
					Profile: p.Capped(a.cfg.Programs[prog.Name]), Resolve: a.cfg.Resolve, Targets: ts})
				a.reportRejected(checked)
				if errors.Is(err, engine.ErrNoTargets) {
					return &exitError{exitScope, err}
				}
				if err != nil {
					return err
				}
				if !a.json {
					fmt.Fprintf(a.err, "Started %s for program %s (profile %s, scope revision %d)\n", job.ID, prog.Name, profileName, job.ScopeRevision)
				}
				return a.runJob(ctx, s, e, job, opts, noExport)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&program, "program", "", "program whose scope applies (required with --input)")
	f.StringArrayVar(&targets, "target", nil, "domain, subdomain or URL (repeatable)")
	f.StringArrayVar(&inputs, "input", nil, "file with one target per line, an ORCA urls.jsonl, or - for standard input (repeatable)")
	f.StringVar(&profileName, "profile", "", "quick, standard, deep or a custom profile")
	f.StringSliceVar(&tools, "tools", nil, "comma-separated tools: "+strings.Join(adapter.Names(), ", "))
	f.IntVar(&depth, "depth", 0, "crawl depth")
	f.Float64Var(&rate, "rate", 0, "requests per second per host")
	f.DurationVar(&timeout, "timeout", 0, "time limit of each tool execution, for example 10m")
	f.IntVar(&workers, "workers", 0, "tool processes running at the same time")
	f.BoolVar(&headless, "headless", false, "let Katana drive an installed Chrome")
	f.BoolVar(&subdomains, "include-subdomains", false, "without --program: also authorize all subdomains of --target")
	f.BoolVar(&noExport, "no-export", false, "store results without writing files")
	of.register(cmd)
	return cmd
}

func (a *app) readTargets(path string) (ts []model.Target, err error) {
	if path == "-" {
		return target.Read(a.in)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return target.Read(f)
}

// reconProgram returns the named program, or creates one whose scope is
// exactly the single target the researcher typed.
func (a *app) reconProgram(ctx context.Context, s store.Store, name string, ts []model.Target, fromFile, subdomains bool) (model.Program, error) {
	if name != "" {
		if subdomains {
			return model.Program{}, usageError("--include-subdomains only applies without --program; use: orca scope add --program %s --include '*.DOMAIN'", name)
		}
		p, err := s.Program(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return p, usageError("program %q does not exist; create it with: orca program create %s", name, name)
		}
		return p, err
	}
	if fromFile || len(ts) != 1 {
		return model.Program{}, usageError("--program is required for --input and for more than one target, because the program defines what is authorized")
	}
	t := ts[0]
	if t.Kind == target.KindInvalid {
		return model.Program{}, usageError("target %q: %s", t.Original, t.Reason)
	}
	if err := config.ValidName(t.Host); err != nil {
		return model.Program{}, usageError("cannot derive a program name from %s; use --program", t.Host)
	}
	p, err := s.Program(ctx, t.Host)
	if err == nil {
		if subdomains {
			return p, usageError("program %s already exists; use: orca scope add --program %s --include '*.%s'", p.Name, p.Name, t.Host)
		}
		return p, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return p, err
	}
	texts := []string{t.Host}
	if t.Kind == target.KindURL {
		u, err := urlx.Parse(t.Value)
		if err != nil {
			return p, err
		}
		if dir := u.Path[:strings.LastIndexByte(u.Path, '/')+1]; dir != "/" {
			texts[0] = u.Origin() + dir
		}
	}
	if subdomains {
		texts = append(texts, "*."+t.Host)
	}
	var rules []model.ScopeRule
	for _, text := range texts {
		r, err := scope.ParseRule(text, false)
		if err != nil {
			return p, &exitError{exitUsage, err}
		}
		rules = append(rules, model.ScopeRule{Pattern: r.Pattern})
	}
	if p, err = s.CreateProgram(ctx, t.Host); err != nil {
		return p, err
	}
	if p.Revision, err = s.SetScope(ctx, p.ID, rules); err != nil {
		return p, err
	}
	if !a.json {
		fmt.Fprintf(a.err, "Created program %s with scope: %s\n", p.Name, strings.Join(texts, ", "))
	}
	return p, nil
}

func (a *app) reportRejected(ts []model.Target) {
	if a.json {
		return // manifest.json lists every target
	}
	n := 0
	for _, t := range ts {
		if t.Accepted {
			continue
		}
		if n++; n <= 10 {
			fmt.Fprintf(a.err, "Skipped %q: %s\n", urlx.Redact(t.Original), t.Reason)
		}
	}
	if n > 10 {
		fmt.Fprintf(a.err, "Skipped %d more targets; manifest.json lists all of them.\n", n-10)
	}
}

func (a *app) detect(ctx context.Context, tools []string) (engine.ToolRunner, error) {
	r := engine.ToolRunner{}
	var errs []error
	for _, name := range tools {
		ad, err := adapter.Get(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		info, err := adapter.Detect(ctx, ad, a.cfg.Tools[name].Path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r[name] = info
	}
	return r, errors.Join(errs...)
}

func (a *app) engine(s store.Store, r engine.Runner) *engine.Engine {
	e := &engine.Engine{Store: s, Runner: r, Log: a.log, Workers: a.cfg.Workers, Getenv: os.Getenv,
		Program: func(name string) config.Program { return a.cfg.Programs[name] }}
	if !a.json {
		e.Progress = func(t model.Task) {
			note := ""
			switch {
			case t.Error != "":
				note = ": " + t.Error
			case t.Stats.TimedOut:
				note = " (time limit reached)"
			case len(t.Stats.Warnings) > 0:
				note = " (" + strings.Join(t.Stats.Warnings, ", ") + ")"
			case t.Stats.BudgetHit:
				note = " (request budget reached)"
			}
			fmt.Fprintf(a.err, "  %-9s %-9s %s  %d findings, %d requests%s\n", t.State, t.Tool, seedLabel(t), t.Stats.Findings, t.Stats.Requests, note)
		}
	}
	return e
}

// seedLabel names what a task started from.
func seedLabel(t model.Task) string {
	s := urlx.Redact(t.Seed)
	if n := len(t.URLs); n > 1 {
		s += fmt.Sprintf(" and %d more links", n-1)
	}
	return s
}

type runReport struct {
	Run    string         `json:"run"`
	State  model.JobState `json:"state"`
	Output string         `json:"output,omitempty"`
	Stats  model.JobStats `json:"stats"`
	Error  string         `json:"error,omitempty"`
}

// runJob executes a job, exports what it has and maps the outcome to an exit
// code. Results are exported even when the run was interrupted.
func (a *app) runJob(ctx context.Context, s store.Store, e *engine.Engine, job model.Job, opts export.Options, noExport bool) error {
	state, runErr := e.Run(ctx, job)
	if errors.Is(runErr, store.ErrBusy) {
		return fmt.Errorf("%w; if that process crashed, try again in 30 seconds", runErr)
	}
	if errors.Is(runErr, engine.ErrFinished) || errors.Is(runErr, store.ErrLease) {
		return runErr
	}
	ctx = context.WithoutCancel(ctx)
	rep := runReport{Run: job.ID, State: state}
	job, err := s.Job(ctx, job.ID)
	if err != nil {
		return errors.Join(runErr, err)
	}
	if !noExport {
		if rep.Output, err = export.Write(ctx, s, job, opts); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("results are stored, but the export failed: %w", err))
		}
	}
	if rep.Stats, err = s.Stats(ctx, job.Seq); err != nil {
		return errors.Join(runErr, err)
	}
	if runErr != nil {
		rep.Error = runErr.Error()
	}
	if a.json {
		if err := a.printJSON(rep); err != nil {
			return err
		}
	} else {
		a.printReport(rep)
	}
	code := 0
	switch state {
	case model.JobPartial:
		code = exitPartial
	case model.JobPaused:
		code = exitInterrupted
	case model.JobFailed, model.JobCancelled:
		code = exitFailure
	}
	if runErr != nil {
		code = exitFailure
	}
	if code == 0 {
		return nil
	}
	return &exitError{code: code, err: runErr}
}

func (a *app) printReport(r runReport) {
	st := r.Stats
	w := a.out
	fmt.Fprintf(w, "\nRun %s: %s\n", r.Run, strings.ReplaceAll(string(r.State), "_", " "))
	fmt.Fprintf(w, "  Unique URLs   %d (%d endpoints on %d hosts)\n", st.UniqueURLs, st.Endpoints, st.Hosts)
	for _, tool := range slices.Sorted(maps.Keys(st.URLsByTool)) {
		fmt.Fprintf(w, "    %-11s %d\n", tool, st.URLsByTool[tool])
	}
	fmt.Fprintf(w, "  Multi-tool    %d URLs found by more than one tool\n", st.MultiTool)
	blocked := 0
	for _, n := range st.Blocked {
		blocked += n
	}
	fmt.Fprintf(w, "  Requests      %d sent, %d blocked\n", st.Requests, blocked)
	if st.Warnings > 0 {
		fmt.Fprintf(w, "  Warnings      %d tasks had problems with a source, so results may be missing\n", st.Warnings)
	}
	fmt.Fprintf(w, "  Out of scope  %d URLs recorded, not crawled\n", st.OutOfScope)
	if r.Output != "" {
		fmt.Fprintf(w, "  Results       %s\n", r.Output)
	}
	switch r.State {
	case model.JobPaused:
		fmt.Fprintf(w, "The run is incomplete. Continue it with: orca jobs resume %s\n", r.Run)
	case model.JobPartial, model.JobFailed:
		fmt.Fprintf(w, "Some tasks did not finish. See: orca jobs status %s\n", r.Run)
	}
}
