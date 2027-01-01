package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

// formatList is the value of --format and --report-format. It rejects unknown
// formats while the command line is read, before anything runs.
type formatList struct {
	names []string
	parse func([]string) ([]string, error)
}

func (l *formatList) Set(s string) error {
	f, err := l.parse(append(slices.Clone(l.names), strings.Split(s, ",")...))
	if err == nil {
		l.names = f
	}
	return err
}
func (l *formatList) String() string { return strings.Join(l.names, ",") }
func (l *formatList) Type() string   { return "formats" }

// outputFlags are shared by recon, jobs resume and results export.
type outputFlags struct {
	dir, layout string
	tree        bool
	formats     formatList
	report      bool
	reportAs    formatList
	secrets     bool
	noExport    bool
}

// register adds the options. kept says that the command continues a run and
// uses the choices of that run by default.
func (o *outputFlags) register(cmd *cobra.Command, kept bool) {
	formats, dir, layout, reports := "txt", "from configuration: results", "from configuration: flat", "html"
	if kept {
		formats, dir, layout, reports = "those of the run", "that of the run", "that of the run", "those of the run, or html"
	}
	f := cmd.Flags()
	o.formats.parse, o.reportAs.parse = export.ParseFormats, export.ParseReportFormats
	f.Var(&o.formats, "format", "result file formats, separated by commas: "+strings.Join(export.Formats, ", ")+" (default: "+formats+")")
	f.StringVar(&o.dir, "output-dir", "", "directory for results (default "+dir+")")
	f.StringVar(&o.layout, "output-layout", "", "flat or tree (default "+layout+")")
	f.BoolVar(&o.tree, "tree", false, "same as --output-layout tree; works with every format")
	f.BoolVar(&o.report, "report", false, "also write a security analysis report with graphs (report.html)")
	f.Var(&o.reportAs, "report-format", "report formats, separated by commas: "+strings.Join(report.Formats, ", ")+" (default: "+reports+"); implies --report")
	f.BoolVar(&o.secrets, "include-secrets", false, "write credentials and sensitive parameter values in plain text")
}

// registerNoExport adds --no-export, for commands that also do other work.
func (o *outputFlags) registerNoExport(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.noExport, "no-export", false, "store results without writing files")
}

// chosen reports whether an option that says how to write results was given.
func (o *outputFlags) chosen() bool {
	return o.dir != "" || o.layout != "" || o.tree || o.secrets || o.report || len(o.formats.names)+len(o.reportAs.names) > 0
}

// resume returns the options for continuing a run: how it was started, except
// where the command line says something else.
func (o *outputFlags) resume(c config.Config, kept model.JobOutput) (export.Options, error) {
	if kept.NoExport && !o.chosen() {
		o.noExport = true
	}
	if kept.Dir != "" {
		c.Output.Dir, c.Output.Layout = kept.Dir, kept.Layout
	}
	out, err := o.options(c)
	if err != nil || o.noExport {
		return out, err
	}
	if len(o.formats.names) == 0 && len(kept.Formats) > 0 {
		out.Formats = kept.Formats
	}
	if len(out.Report) == 0 {
		out.Report = kept.Report
	}
	return out, nil
}

// output describes the options for the stored run. It leaves out
// --include-secrets, which has to be given each time.
func (o *outputFlags) output(e export.Options) (model.JobOutput, error) {
	dir, err := filepath.Abs(e.Dir) // the run may be resumed from another folder
	return model.JobOutput{Dir: dir, Layout: e.Layout, Formats: e.Formats, Report: e.Report, NoExport: o.noExport}, err
}

func (o *outputFlags) options(c config.Config) (export.Options, error) {
	out := export.Options{Dir: c.Output.Dir, Layout: c.Output.Layout, ByTool: c.Output.ByTool, IncludeSecrets: o.secrets,
		Formats: export.DefaultFormats}
	if len(o.formats.names) > 0 {
		if o.noExport {
			return out, usageError("--format conflicts with --no-export, which writes no files")
		}
		out.Formats = o.formats.names
	}
	if o.report || len(o.reportAs.names) > 0 {
		if o.noExport {
			return out, usageError("--report conflicts with --no-export, which writes no files")
		}
		if out.Report = o.reportAs.names; len(out.Report) == 0 {
			out.Report = report.Formats[:1]
		}
	}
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

// outputArgs accepts no arguments. It explains the likely mistakes of writing
// "--format txt json" and "--report html".
func outputArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if _, err := export.ParseFormats(args[:1]); err == nil {
		return usageError("unexpected argument %q; separate formats with commas, as in --format txt,json", args[0])
	}
	if _, err := export.ParseReportFormats(strings.Split(args[0], ",")); err == nil {
		return usageError("unexpected argument %q; choose the formats of the report with --report-format %s", args[0], args[0])
	}
	return &exitError{exitUsage, cobra.NoArgs(cmd, args)}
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
		addToScope, probe    bool
		sources, without     []string
		expand               int
		of                   outputFlags
	)
	cmd := &cobra.Command{
		Use: "recon", Short: "Discover URLs and endpoints of authorized targets", Args: outputArgs,
		Long: `Discover URLs and endpoints of authorized targets.

Targets come from --target and --input. An input file has one domain, subdomain
or URL per line; every one of them is crawled and gets its own results.

Without --program, ORCA creates a program whose scope is exactly the targets
you supplied. Other hosts that turn up are recorded, but never requested.

Results are written as .txt files. Use --format to choose other formats; only
the ones you name are written.

ORCA reads the pages and scripts that the crawlers open. It finds endpoints that
only code, source maps, forms and API descriptions name, and scores every
endpoint; "orca results top" shows where to look first.

The tool osint asks external sources, such as URL archives, certificate logs
and passive DNS, what they know about the domain. It works without keys; more
sources answer when you add some. See: orca sources list

With --report, ORCA also writes a security report: endpoints sorted into groups
such as authentication and administration, and patterns that deserve a check by
hand.`,
		Example: `  orca recon --input subdomains.txt --tree
  orca recon --input subdomains.txt --tree --format json
  orca recon --target example.com --format txt,json
  orca recon --target example.com --tree --report
  orca recon --target example.com --report-format html,csv
  orca recon --target example.com --include-subdomains --sources virustotal,certificates
  subfinder -d example.com -silent | orca recon --input - --tree
  orca recon --program example-program --input targets.txt --tree
  orca recon --target example.com --tools katana --include-subdomains`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			opts, err := of.options(a.cfg)
			if err != nil {
				return err
			}
			output, err := of.output(opts)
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
			if set("expand-hosts") {
				p.ExpandHosts = expand
			}
			p.ProbeURLs = probeURLs(p, probe, set("probe"))
			if len(sources) > 0 && !slices.Contains(p.Tools, adapter.OSINT) {
				p.Tools = append(slices.Clone(p.Tools), adapter.OSINT)
			}
			if err := errors.Join(p.Validate(), a.cfg.Validate()); err != nil {
				return &exitError{exitUsage, err}
			}
			runner, err := a.detect(ctx, p.Tools)
			if err != nil {
				return &exitError{exitUsage, err}
			}
			asked := 0
			if runner.Sources != nil {
				if p.Sources, asked, err = chooseSources(runner.Sources, p, sources, without); err != nil {
					return &exitError{exitUsage, err}
				}
			} else if len(without) > 0 {
				return usageError("--exclude-sources needs the tool %s", adapter.OSINT)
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
				prog, err := a.reconProgram(ctx, s, programRequest{name: program, targets: ts,
					typed: len(inputs) == 0 && len(ts) == 1, subdomains: subdomains, addToScope: addToScope})
				if err != nil {
					return err
				}
				e := a.engine(s, runner)
				job, checked, err := e.Create(ctx, engine.Request{Program: prog, ProfileName: profileName,
					Profile: p.Capped(a.cfg.Programs[prog.Name]), Resolve: a.cfg.Resolve, Targets: ts, Output: output})
				a.reportRejected(prog, checked, of.noExport, opts.Formats)
				if errors.Is(err, engine.ErrNoTargets) {
					return &exitError{exitScope, err}
				}
				if err != nil {
					return err
				}
				if !a.json {
					fmt.Fprintf(a.err, "Started %s for program %s (profile %s, scope revision %d)\n", job.ID, prog.Name, profileName, job.ScopeRevision)
					if asked > 0 {
						a.printSources(runner.Sources, asked)
					}
				}
				return a.runJob(ctx, s, e, job, opts, of.noExport)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&program, "program", "", "program whose scope applies (default: one that covers exactly the targets)")
	f.StringArrayVar(&targets, "target", nil, "domain, subdomain or URL (repeatable)")
	f.StringArrayVar(&inputs, "input", nil, "file with one target per line, a urls or hosts file from ORCA (any format), or - for standard input (repeatable)")
	f.StringVar(&profileName, "profile", "", "quick, standard, deep or a custom profile")
	f.StringSliceVar(&tools, "tools", nil, "comma-separated tools: "+strings.Join(adapter.Names(), ", "))
	f.StringSliceVar(&sources, "sources", nil, "ask only these external sources or categories, separated by commas (default: all that can be asked; see orca sources list)")
	f.StringSliceVar(&without, "exclude-sources", nil, "do not ask these external sources or categories")
	f.IntVar(&expand, "expand-hosts", 0, "how many discovered hosts in scope are crawled too (default from the profile)")
	f.IntVar(&depth, "depth", 0, "crawl depth")
	f.Float64Var(&rate, "rate", 0, "requests per second per host")
	f.DurationVar(&timeout, "timeout", 0, "time limit of each tool execution, for example 10m")
	f.IntVar(&workers, "workers", 0, "tool processes running at the same time")
	f.BoolVar(&headless, "headless", false, "let Katana drive an installed Chrome")
	f.BoolVar(&probe, "probe", false, fmt.Sprintf("also send one GET request to each endpoint that was found but not opened, at most %d per run (default from the profile: on in deep)", defaultProbeURLs))
	f.BoolVar(&subdomains, "include-subdomains", false, "when creating a program or with --add-to-scope: also authorize all subdomains of the targets")
	f.BoolVar(&addToScope, "add-to-scope", false, "authorize the targets in a program that already exists; its exclusions still win")
	of.register(cmd, false)
	of.registerNoExport(cmd)
	return cmd
}

// defaultProbeURLs is what --probe means in a profile without a number.
const defaultProbeURLs = 1000

// probeURLs returns how many endpoints ORCA opens itself. A run with only
// passive tools promises not to contact the target, so a profile alone does
// not make it do that.
func probeURLs(p config.Profile, probe, given bool) int {
	switch {
	case given && !probe:
		return 0
	case given && p.ProbeURLs == 0:
		return defaultProbeURLs
	case !given && !slices.ContainsFunc(p.Tools, adapter.IsActive):
		return 0
	}
	return p.ProbeURLs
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

// programRequest says which program a run belongs to.
type programRequest struct {
	name       string // empty: derive it from the targets
	targets    []model.Target
	typed      bool // exactly one target, given directly
	subdomains bool
	addToScope bool
}

// reconProgram returns the program of a run. Without a name it creates one
// whose scope is exactly the targets the researcher supplied. The scope of an
// existing program only grows when the researcher asks for it.
func (a *app) reconProgram(ctx context.Context, s store.Store, r programRequest) (model.Program, error) {
	name := r.name
	if name == "" {
		var err error
		if name, err = programName(r.targets, r.typed); err != nil {
			return model.Program{}, err
		}
	}
	p, err := s.Program(ctx, name)
	exists := err == nil
	switch {
	case errors.Is(err, store.ErrNotFound) && r.name != "":
		return p, usageError("program %q does not exist; create it with: orca program create %s", name, name)
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return p, err
	case exists && !r.addToScope:
		if r.subdomains {
			return p, usageError("program %s already exists, so --include-subdomains also needs --add-to-scope", name)
		}
		return p, nil
	}
	var current []model.ScopeRule
	if exists {
		rev, err := s.Scope(ctx, p.ID, 0)
		if err != nil {
			return p, err
		}
		current = rev.Rules
	}
	// Parse the rules first, so that a bad target does not leave an empty
	// program behind.
	added, err := targetRules(r.targets, r.subdomains, current)
	if err != nil {
		return p, &exitError{exitUsage, err}
	}
	if !exists {
		if p, err = s.CreateProgram(ctx, name); err != nil {
			return p, err
		}
	}
	if len(added) == 0 {
		return p, nil
	}
	if p.Revision, err = s.SetScope(ctx, p.ID, append(current, added...)); err != nil {
		return p, err
	}
	if err := s.Audit(ctx, "", "scope_changed", fmt.Sprintf("program=%s revision=%d rules=%d", p.Name, p.Revision, len(current)+len(added))); err != nil {
		return p, err
	}
	if !a.json {
		text := fmt.Sprintf("%d rules from your targets (orca scope list --program %s shows them)", len(added), p.Name)
		if len(added) <= 5 {
			var patterns []string
			for _, r := range added {
				patterns = append(patterns, r.Pattern)
			}
			text = strings.Join(patterns, ", ")
		}
		if exists {
			fmt.Fprintf(a.err, "Added to the scope of program %s: %s\n", p.Name, text)
		} else {
			fmt.Fprintf(a.err, "Created program %s with scope: %s\n", p.Name, text)
		}
	}
	return p, nil
}

// programName names the program of a run without --program: the host itself
// for one typed target, otherwise the registered domain of the targets.
func programName(ts []model.Target, typed bool) (string, error) {
	domains := map[string]bool{}
	for _, t := range ts {
		switch {
		case t.Kind == target.KindInvalid && typed:
			return "", usageError("target %q: %s", t.Original, t.Reason)
		case t.Kind == target.KindInvalid:
		case typed:
			domains[t.Host] = true
		default:
			domains[urlx.RegisteredDomain(t.Host)] = true
		}
	}
	if len(domains) == 0 {
		return "", usageError("none of the %d targets is a valid host or URL; the first one is %q: %s", len(ts), urlx.Redact(ts[0].Original), ts[0].Reason)
	}
	names := slices.SortedFunc(maps.Keys(domains), func(a, b string) int { // addresses last
		if x, y := urlx.IsIP(a), urlx.IsIP(b); x != y {
			if y {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	name := names[0]
	if n := len(names) - 1; n > 0 {
		name = fmt.Sprintf("%s-and-%d-more", name, n)
	}
	if err := config.ValidName(name); err != nil {
		return "", usageError("cannot derive a program name from %s; use: orca program create NAME, then --program NAME --add-to-scope", names[0])
	}
	return name, nil
}

// targetRules returns the scope rules that authorize exactly the given
// targets and are not in current yet.
func targetRules(ts []model.Target, subdomains bool, current []model.ScopeRule) ([]model.ScopeRule, error) {
	seen := map[model.ScopeRule]bool{}
	for _, r := range current {
		seen[r] = true
	}
	var out []model.ScopeRule
	for _, t := range ts {
		if t.Kind == target.KindInvalid {
			continue
		}
		texts := []string{t.Host}
		if t.Kind == target.KindURL {
			u, err := urlx.Parse(t.Value)
			if err != nil {
				return nil, err
			}
			if dir := u.Path[:strings.LastIndexByte(u.Path, '/')+1]; dir != "/" {
				texts[0] = u.Origin() + dir
			}
		}
		if subdomains && !urlx.IsIP(t.Host) {
			texts = append(texts, "*."+t.Host)
		}
		for _, text := range texts {
			r, err := scope.ParseInclude(text)
			if err != nil {
				return nil, err
			}
			if rule := (model.ScopeRule{Pattern: r.Pattern}); !seen[rule] {
				seen[rule] = true
				out = append(out, rule)
			}
		}
	}
	return out, nil
}

func (a *app) reportRejected(p model.Program, ts []model.Target, noExport bool, formats []string) {
	if a.json {
		return // the results list them
	}
	n, missing := 0, 0
	for _, t := range ts {
		if t.Accepted {
			continue
		}
		if t.Reason == scope.ReasonNotIncluded {
			missing++
		}
		if n++; n <= 10 {
			fmt.Fprintf(a.err, "Skipped %q: %s\n", urlx.Redact(t.Original), t.Reason)
		}
	}
	if n > 10 {
		where := "manifest.json, which orca results export --format json writes,"
		if !noExport && slices.Contains(formats, "json") {
			where = "manifest.json"
		} else if !noExport && slices.Contains(formats, "txt") {
			where = "summary.txt"
		}
		fmt.Fprintf(a.err, "Skipped %d more targets; %s lists all of them.\n", n-10, where)
	}
	if missing > 0 {
		fmt.Fprintf(a.err, "Program %s does not include %d of your targets. If you are authorized to test them, run again with --add-to-scope.\n", p.Name, missing)
	}
}

// detect asks the tools for their versions and options, all at the same time.
func (a *app) detect(ctx context.Context, tools []string) (engine.ToolRunner, error) {
	own, _ := version()
	r := engine.ToolRunner{Tools: map[string]adapter.Info{adapter.Builtin: {Version: own}}}
	if slices.Contains(tools, adapter.OSINT) {
		var err error
		if r.Sources, err = a.sources(nil); err != nil {
			return r, err
		}
	}
	infos, errs := make([]adapter.Info, len(tools)), make([]error, len(tools))
	var wg sync.WaitGroup
	for i, name := range tools {
		wg.Go(func() {
			infos[i], errs[i] = a.detectTool(ctx, name)
		})
	}
	wg.Wait()
	for i, name := range tools {
		if errs[i] == nil {
			r.Tools[name] = infos[i]
		}
	}
	return r, errors.Join(errs...)
}

func (a *app) detectTool(ctx context.Context, name string) (adapter.Info, error) {
	ad, err := adapter.Get(name)
	if err != nil {
		return adapter.Info{}, err
	}
	if name == adapter.OSINT {
		own, _ := version()
		return adapter.Info{Name: name, Mode: ad.Mode(), Version: own}, nil
	}
	return adapter.Detect(ctx, ad, a.cfg.Tools[name].Path)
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
	Run     string         `json:"run"`
	State   model.JobState `json:"state"`
	Output  string         `json:"output,omitempty"`
	Formats []string       `json:"formats,omitempty"`
	Report  []string       `json:"report,omitempty"`           // files
	Leads   *report.Counts `json:"leads,omitempty"`            // of the report, by priority
	Details int            `json:"internal_details,omitempty"` // that the report lists
	Hosts   map[string]int `json:"host_status"`                // number of hosts by outcome; the hosts file has each one
	Stats   model.JobStats `json:"stats"`
	Sources sourceSums     `json:"sources,omitempty"` // what external sources gave
	Error   string         `json:"error,omitempty"`
}

// report collects a stored run's statistics.
func (a *app) report(ctx context.Context, s store.Store, job model.Job) (r runReport, err error) {
	r = runReport{Run: job.ID, State: job.State, Hosts: map[string]int{}}
	if r.Stats, err = s.Stats(ctx, job.Seq); err != nil {
		return r, err
	}
	hosts, err := export.Hosts(ctx, s, job)
	if err != nil {
		return r, err
	}
	for _, h := range hosts {
		r.Hosts[h.Status]++
	}
	tasks, err := s.Tasks(ctx, job.Seq)
	r.Sources = sumSources(tasks)
	return r, err
}

// runJob executes a job and prints its report.
func (a *app) runJob(ctx context.Context, s store.Store, e *engine.Engine, job model.Job, opts export.Options, noExport bool) error {
	rep, err := a.execute(ctx, s, e, job, opts, noExport)
	if rep == nil {
		return err
	}
	if !a.json {
		a.printReport(*rep)
	} else if perr := a.printJSON(rep); perr != nil {
		return perr
	}
	return err
}

// execute runs a job, exports what it has and maps the outcome to an exit
// code. Results are exported even when the run was interrupted. The report is
// nil if the job could not be started.
func (a *app) execute(ctx context.Context, s store.Store, e *engine.Engine, job model.Job, opts export.Options, noExport bool) (*runReport, error) {
	state, runErr := e.Run(ctx, job)
	if errors.Is(runErr, store.ErrBusy) {
		return nil, fmt.Errorf("%w; if that process crashed, try again in 30 seconds", runErr)
	}
	if errors.Is(runErr, engine.ErrFinished) || errors.Is(runErr, store.ErrLease) {
		return nil, runErr
	}
	ctx = context.WithoutCancel(ctx)
	job, err := s.Job(ctx, job.ID)
	if err != nil {
		return nil, errors.Join(runErr, err)
	}
	rep, err := a.report(ctx, s, job)
	if err != nil {
		return nil, errors.Join(runErr, err)
	}
	rep.State = state
	if !noExport {
		opts.Scorer = a.scorer
		var totals report.Totals
		if rep.Output, totals, err = export.WriteReport(ctx, s, job, opts); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("results are stored, but the export failed: %w", err))
		} else {
			rep.Formats = opts.Formats
			if len(opts.Report) > 0 {
				rep.Report, rep.Leads, rep.Details = export.ReportFiles(rep.Output, opts.Report), &totals.Leads, totals.Internal
			}
		}
	}
	if runErr != nil {
		rep.Error = runErr.Error()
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
		return &rep, nil
	}
	return &rep, &exitError{code: code, err: runErr}
}

// printLeads says where the security report is and how much there is to check.
func printLeads(w io.Writer, files []string, leads *report.Counts, details int) {
	for _, f := range files {
		fmt.Fprintf(w, "  Report        %s\n", f)
	}
	if leads != nil {
		fmt.Fprintf(w, "  Leads         %d high, %d medium and %d low priority, to check by hand\n", leads.High, leads.Medium, leads.Low)
	}
	if details > 0 {
		fmt.Fprintf(w, "  Internal      %d internal hosts, addresses, paths and other details\n", details)
	}
}

func (a *app) printReport(r runReport) {
	st := r.Stats
	w := a.out
	fmt.Fprintf(w, "\nRun %s: %s\n", r.Run, strings.ReplaceAll(string(r.State), "_", " "))
	var parts []string
	for _, status := range export.HostStatuses {
		if n := r.Hosts[status]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ReplaceAll(status, "_", " ")))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "  Target hosts  %s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(w, "  Unique URLs   %d (%d endpoints on %d hosts)\n", st.UniqueURLs, st.Endpoints, st.Hosts)
	for _, tool := range slices.Sorted(maps.Keys(st.URLsByTool)) {
		fmt.Fprintf(w, "    %-11s %d\n", tool, st.URLsByTool[tool])
	}
	fmt.Fprintf(w, "  Multi-tool    %d URLs found by more than one tool\n", st.MultiTool)
	if r.Sources != nil {
		fmt.Fprintf(w, "  Sources       %s\n", r.Sources)
		fmt.Fprintf(w, "  Known hosts   %d in scope, %d out of scope; %d services with a port\n", st.Names, st.NamesOut, st.Services)
	}
	if st.Routes > 0 {
		fmt.Fprintf(w, "  In code       %d endpoints named by scripts, forms and API descriptions\n", st.Routes)
	}
	blocked := 0
	for _, n := range st.Blocked {
		blocked += n
	}
	fmt.Fprintf(w, "  Requests      %d sent, %d blocked\n", st.Requests, blocked)
	if st.Shared > 0 {
		fmt.Fprintf(w, "  Saved         %d requests, because one crawler had already received the page\n", st.Shared)
	}
	if n := st.Blocked[proxy.BlockWrite]; n > 0 {
		fmt.Fprintf(w, "  Not sent      %d of the blocked requests could change data, such as POST. Their addresses are in the results\n", n)
	}
	if st.Warnings > 0 {
		fmt.Fprintf(w, "  Warnings      %d tasks had problems with a source, so results may be missing\n", st.Warnings)
	}
	fmt.Fprintf(w, "  Out of scope  %d URLs recorded, not crawled\n", st.OutOfScope)
	if r.Output != "" {
		fmt.Fprintf(w, "  Results       %s\n", r.Output)
		fmt.Fprintf(w, "  Format        %s\n", strings.Join(r.Formats, ", "))
	}
	printLeads(w, r.Report, r.Leads, r.Details)
	if st.UniqueURLs > 0 {
		fmt.Fprintf(w, "Where to look first: orca results top --run %s\n", r.Run)
	}
	switch r.State {
	case model.JobPaused:
		fmt.Fprintf(w, "The run is incomplete. Continue it with: orca jobs resume %s\n", r.Run)
	case model.JobPartial, model.JobFailed:
		if n := r.Hosts[export.HostNoAnswer]; n > 0 {
			fmt.Fprintf(w, "Hosts without an answer: %d. Try them again with: orca jobs resume %s\n", n, r.Run)
		}
		fmt.Fprintf(w, "Some tasks did not finish. See: orca jobs status %s\n", r.Run)
	}
}
