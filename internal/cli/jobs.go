package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

func (a *app) jobsCmd() *cobra.Command {
	var program string
	var limit int
	list := &cobra.Command{
		Use: "list", Short: "List runs, newest first", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				js, err := s.Jobs(cmd.Context(), program, limit)
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(append([]model.Job{}, js...))
				}
				return a.table("RUN\tPROGRAM\tSTATE\tPROFILE\tCREATED", func(w io.Writer) {
					for _, j := range js {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", j.ID, j.Program, j.State, j.Profile, j.CreatedAt.Local().Format("2006-01-02 15:04"))
					}
				})
			})
		},
	}
	list.Flags().StringVar(&program, "program", "", "only this program")
	list.Flags().IntVar(&limit, "limit", 50, "maximum number of runs")

	status := &cobra.Command{
		Use: "status RUN_ID", Short: "Show a run and its tasks", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				j, err := s.Job(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				tasks, err := s.Tasks(cmd.Context(), j.Seq)
				if err != nil {
					return err
				}
				rep, err := a.report(cmd.Context(), s, j)
				if err != nil {
					return err
				}
				for i := range tasks {
					tasks[i].Seed = seedLabel(tasks[i])
					if tasks[i].State == model.TaskRunning && j.State != model.JobRunning {
						tasks[i].State = model.TaskQueued // its process is gone; resuming starts it again
					}
				}
				if a.json {
					return a.printJSON(map[string]any{"job": j, "tasks": tasks, "host_status": rep.Hosts, "stats": rep.Stats})
				}
				a.printReport(rep)
				fmt.Fprintln(a.out)
				return a.table("TOOL\tSTATE\tATTEMPTS\tFINDINGS\tREQUESTS\tSEED\tNOTE", func(w io.Writer) {
					for _, t := range tasks {
						note := t.Error
						if t.Stats.TimedOut {
							note = strings.TrimSpace(note + " time limit reached")
						}
						if t.Error == "" && len(t.Stats.Warnings) > 0 {
							note = strings.TrimSpace(note + " " + strings.Join(t.Stats.Warnings, ", "))
						}
						fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\t%s\n", t.Tool, t.State, t.Attempts, t.Stats.Findings, t.Stats.Requests, t.Seed, note)
					}
				})
			})
		},
	}

	cancel := &cobra.Command{
		Use: "cancel RUN_ID", Short: "Cancel a run", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				j, err := s.Job(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if j.State.Finished() {
					return fmt.Errorf("run %s is already %s", j.ID, j.State)
				}
				state, err := s.CancelJob(cmd.Context(), j.Seq)
				if err != nil {
					return err
				}
				if err := s.Audit(cmd.Context(), j.ID, "cancel_requested", ""); err != nil {
					return err
				}
				if a.json {
					return a.printJSON(map[string]string{"run": j.ID, "state": string(state)})
				}
				if state == model.JobCancelled {
					fmt.Fprintf(a.out, "Cancelled %s.\n", j.ID)
				} else {
					fmt.Fprintf(a.out, "Asked %s to stop. It ends within a few seconds and keeps its results.\n", j.ID)
				}
				return nil
			})
		},
	}

	var of outputFlags
	resume := &cobra.Command{
		Use: "resume RUN_ID", Short: "Continue an interrupted run or retry failed tasks", Args: cobra.ExactArgs(1),
		Long: `Continue an interrupted run or retry failed tasks.

The results go to the same folder, in the same layout and formats and with the
same security report as before. Options given here replace those of the run.
Only --include-secrets is not remembered.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if _, err := of.options(a.cfg); err != nil {
				return err // before the database is opened
			}
			return a.withStore(ctx, func(s store.Store) error {
				j, err := s.Job(ctx, args[0])
				if err != nil {
					return err
				}
				opts, err := of.resume(a.cfg, j.Output)
				if err != nil {
					return err
				}
				tasks, err := s.Tasks(ctx, j.Seq)
				if err != nil {
					return err
				}
				var tools []string
				for _, t := range tasks {
					if !slices.Contains(tools, t.Tool) {
						tools = append(tools, t.Tool)
					}
				}
				runner, err := a.detect(ctx, tools)
				if err != nil {
					return &exitError{exitUsage, err}
				}
				switch j.State {
				case model.JobRunning, model.JobCompleted, model.JobCancelled: // refused below
				default:
					if of.noExport {
						break
					}
					output, err := of.output(opts)
					if err != nil {
						return err
					}
					if err := s.SetOutput(ctx, j.Seq, output); err != nil {
						return err
					}
				}
				e := a.engine(s, runner)
				e.ReadContent = len(opts.Report) > 0
				return a.runJob(ctx, s, e, j, opts, of.noExport)
			})
		},
	}
	of.register(resume, true)
	of.registerNoExport(resume)
	return group("jobs", "Inspect and control runs", list, status, cancel, resume)
}

func (a *app) resultsCmd() *cobra.Command {
	var run string
	var filter store.Filter
	filters := func(c *cobra.Command) {
		f := c.Flags()
		f.StringVar(&run, "run", "", "run ID (required)")
		f.StringVar(&filter.Domain, "domain", "", "only this registered domain")
		f.StringVar(&filter.Host, "host", "", "only this hostname")
		f.StringVar(&filter.Tool, "tool", "", "only URLs found by this tool")
		f.BoolVar(&filter.JavaScript, "javascript", false, "only JavaScript resources")
		f.BoolVar(&filter.Params, "parameterized", false, "only URLs with query parameters")
		if err := c.MarkFlagRequired("run"); err != nil {
			panic(err) // programming error: the flag was defined above
		}
	}
	normalize := func() error {
		for _, p := range []*string{&filter.Domain, &filter.Host} {
			if *p != "" {
				h, err := urlx.NormalizeHost(*p)
				if err != nil {
					return &exitError{exitUsage, err}
				}
				*p = h
			}
		}
		if filter.Tool != "" && filter.Tool != engine.InputSource {
			if _, err := adapter.Get(filter.Tool); err != nil {
				return &exitError{exitUsage, err}
			}
		}
		return nil
	}

	var of outputFlags
	var force bool
	exp := &cobra.Command{
		Use: "export", Short: "Write a run's results from storage", Args: outputArgs,
		Example: `  orca results export --run RUN_ID --format json --output-dir ./exports
  orca results export --run RUN_ID --format txt,csv --parameterized --output-dir ./parameters
  orca results export --run RUN_ID --report --output-dir ./report`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts, err := of.options(a.cfg)
			if err != nil {
				return err
			}
			if err := normalize(); err != nil {
				return err
			}
			opts.Filter, opts.Force = filter, force
			return a.withStore(cmd.Context(), func(s store.Store) error {
				j, err := s.Job(cmd.Context(), run)
				if err != nil {
					return err
				}
				dir, totals, err := export.WriteReport(cmd.Context(), s, j, opts)
				if err != nil {
					return err
				}
				files, leads := export.ReportFiles(dir, opts.Report), &totals.Leads
				if len(files) == 0 {
					leads = nil
				}
				if a.json {
					return a.printJSON(struct {
						Run    string         `json:"run"`
						Output string         `json:"output"`
						Report []string       `json:"report,omitempty"`
						Leads  *report.Counts `json:"leads,omitempty"`
						Detail int            `json:"internal_details,omitempty"`
					}{j.ID, dir, files, leads, totals.Internal})
				}
				printLeads(a.err, files, leads, totals.Internal) // standard output stays the directory alone
				_, err = fmt.Fprintln(a.out, dir)
				return err
			})
		},
	}
	filters(exp)
	of.register(exp, false)
	exp.Flags().BoolVar(&force, "force", false, "replace an earlier export of the same run")

	tree := &cobra.Command{
		Use: "tree", Short: "Print a run's URL path tree", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := normalize(); err != nil {
				return err
			}
			return a.withStore(cmd.Context(), func(s store.Store) error {
				j, err := s.Job(cmd.Context(), run)
				if err != nil {
					return err
				}
				return export.Tree(cmd.Context(), s, j, filter, a.json, a.out)
			})
		},
	}
	filters(tree)
	return group("results", "Export and inspect results", exp, tree)
}

func (a *app) doctorCmd() *cobra.Command {
	type check struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	return &cobra.Command{
		Use: "doctor", Short: "Check tools, storage and configuration", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var checks []check
			failed := false
			add := func(name string, err error, detail string) {
				if err != nil {
					detail, failed = err.Error(), true
				}
				checks = append(checks, check{name, err == nil, detail})
			}
			path := a.configPath
			if path == "" {
				path = os.Getenv("ORCA_CONFIG")
			}
			if path == "" {
				path = "built-in defaults"
			}
			add("configuration", nil, path)
			add("database", a.withStore(cmd.Context(), func(s store.Store) error { _, err := s.Programs(cmd.Context()); return err }), a.dbPath())
			for _, name := range adapter.Names() {
				ad, err := adapter.Get(name)
				if err != nil {
					return err
				}
				info, err := adapter.Detect(cmd.Context(), ad, a.cfg.Tools[name].Path)
				add(name, err, fmt.Sprintf("%s at %s (%s)", info.Version, info.Path, info.Mode))
			}
			chrome := "not found; only needed for --headless"
			for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
				if p, err := exec.LookPath(n); err == nil {
					chrome = p
					break
				}
			}
			add("chrome (optional)", nil, chrome)
			var err error
			if a.json {
				err = a.printJSON(checks)
			} else {
				err = a.table("CHECK\tRESULT\tDETAIL", func(w io.Writer) {
					for _, c := range checks {
						r := "ok"
						if !c.OK {
							r = "PROBLEM"
						}
						fmt.Fprintf(w, "%s\t%s\t%s\n", c.Name, r, c.Detail)
					}
				})
			}
			if err == nil && failed {
				return &exitError{code: exitFailure}
			}
			return err
		},
	}
}
