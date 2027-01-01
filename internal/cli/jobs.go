package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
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
				if len(rep.Sources) > 0 {
					if err := a.table(sourceHeader, rep.Sources.rows); err != nil {
						return err
					}
					fmt.Fprintln(a.out)
				}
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
					if t.Tool != adapter.Builtin && !slices.Contains(tools, t.Tool) {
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
				return a.runJob(ctx, s, e, j, opts, of.noExport)
			})
		},
	}
	of.register(resume, true)
	of.registerNoExport(resume)
	return group("jobs", "Inspect and control runs", list, status, cancel, resume, a.deleteCmd())
}

func (a *app) deleteCmd() *cobra.Command {
	return &cobra.Command{
		Use: "delete RUN_ID...", Short: "Delete runs from the database", Args: cobra.MinimumNArgs(1),
		Long: `Delete runs from the database. This cannot be undone.

Exported files stay. ORCA also keeps the list of all URLs that the program ever
had, so a later run still knows what is new.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			return a.withStore(ctx, func(s store.Store) error {
				var jobs []model.Job
				for _, id := range args { // all of them must exist before the first one goes
					j, err := s.Job(ctx, id)
					if err != nil {
						return err
					}
					jobs = append(jobs, j)
				}
				deleted := []string{}
				for _, j := range jobs {
					if err := a.deleteJob(ctx, s, j); err != nil {
						return err
					}
					deleted = append(deleted, j.ID)
				}
				if a.json {
					return a.printJSON(map[string]any{"deleted": deleted})
				}
				fmt.Fprintf(a.out, "Deleted %s. Exported files are still there.\n", strings.Join(deleted, ", "))
				return nil
			})
		},
	}
}

func (a *app) deleteJob(ctx context.Context, s store.Store, j model.Job) error {
	if err := s.DeleteJob(ctx, j.Seq); err != nil {
		return fmt.Errorf("run %s: %w", j.ID, err)
	}
	return s.Audit(ctx, "", "job_deleted", "run="+j.ID+" program="+j.Program)
}
