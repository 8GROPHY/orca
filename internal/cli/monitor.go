package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/diff"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/notify"
	"github.com/8GROPHY/orca/internal/store"
)

// minEvery keeps a typing mistake from crawling a target without a pause.
const minEvery = 10 * time.Minute

// monitor repeats the runs of programs and reports what changed.
type monitor struct {
	*app
	output outputFlags
	hook   *notify.Webhook // nil without one
	every  time.Duration
	keep   int
	limit  int
}

func (a *app) monitorCmd() *cobra.Command {
	var programs []string
	var once, test bool
	m := &monitor{app: a}
	cmd := &cobra.Command{
		Use: "monitor", Short: "Repeat a program's run and report what changed", Args: outputArgs,
		Long: `Repeat the latest run of a program, compare the new results with the earlier
ones, and print what changed.

Start with "orca recon" to choose the targets, the profile and the output. Then
monitor repeats that run with the same settings and with the scope that applies
at the time. A run that was interrupted is continued first.

It keeps running and starts each program again after --every. With --once it
does one round and ends, for cron or the Windows Task Scheduler.

If the section "notify" of the configuration names a webhook of Slack, Discord
or your own service, monitor sends the changes there too, with secrets removed.
It sends nothing when nothing changed.`,
		Example: `  orca recon --program example-program --input targets.txt --tree
  orca monitor --program example-program --every 24h
  orca monitor --program example-program --once --keep 10
  orca monitor --test-notification`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var err error
			if m.hook, err = notify.New(a.cfg.Notify, os.Getenv); err != nil {
				return &exitError{exitUsage, err}
			}
			if test {
				return m.test(ctx)
			}
			switch {
			case len(programs) == 0:
				return usageError("--program is required")
			case once == (m.every != 0):
				return usageError("use either --once or --every, for example --every 24h")
			case !once && m.every < minEvery:
				return usageError("--every must be at least %s", minEvery)
			case m.limit < 1:
				return usageError("--limit must be at least 1")
			case m.keep != 0 && m.keep < 2:
				return usageError("--keep must be at least 2, because monitor compares two runs")
			}
			if _, err := m.output.options(a.cfg); err != nil {
				return err
			}
			for _, name := range programs { // report mistakes before the first long run
				if _, err := m.latest(ctx, name); err != nil {
					return err
				}
			}
			if once {
				return m.round(ctx, programs)
			}
			return m.loop(ctx, programs)
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&programs, "program", nil, "program to repeat (repeatable)")
	f.DurationVar(&m.every, "every", 0, "time from the start of one run to the start of the next, for example 24h")
	f.BoolVar(&once, "once", false, "do one round now and end")
	f.IntVar(&m.keep, "keep", 0, "after a run, delete older runs of the program from the database, except for this many; exported files stay (default: keep all)")
	f.IntVar(&m.limit, "limit", 20, "show at most this many changes of each kind")
	f.BoolVar(&test, "test-notification", false, "send a test message to the configured webhook and end")
	m.output.register(cmd, true)
	m.output.registerNoExport(cmd)
	return cmd
}

func (m *monitor) test(ctx context.Context) error {
	if m.hook == nil {
		return usageError(`no webhook is configured; set "url" in the section "notify" of the configuration`)
	}
	if err := m.hook.Send(ctx, notify.Message{Title: "ORCA test message", Lines: []string{"Notifications work. orca monitor writes here when something changes."}}); err != nil {
		return err
	}
	fmt.Fprintln(m.err, "Sent a test message.")
	return nil
}

// latest returns the latest run of a program.
func (m *monitor) latest(ctx context.Context, program string) (j model.Job, err error) {
	err = m.withStore(ctx, func(s store.Store) error {
		j, err = latestJob(ctx, s, program)
		return err
	})
	return j, err
}

func latestJob(ctx context.Context, s store.Store, program string) (model.Job, error) {
	if _, err := s.Program(ctx, program); err != nil {
		return model.Job{}, err
	}
	jobs, err := s.Jobs(ctx, program, 1)
	if err == nil && len(jobs) == 0 {
		err = usageError("program %s has no run to repeat; start with: orca recon --program %s --target example.com", program, program)
	}
	if err != nil {
		return model.Job{}, err
	}
	return jobs[0], nil
}

// round runs every program once. It goes on after a failure, so that one
// program does not keep the others from being checked.
func (m *monitor) round(ctx context.Context, programs []string) error {
	if len(programs) == 1 {
		return m.check(ctx, programs[0])
	}
	code := 0
	for _, p := range programs {
		err := m.check(ctx, p)
		if ctx.Err() != nil {
			return err
		}
		if err == nil {
			continue
		}
		m.complain(p, err)
		c := exitFailure
		var e *exitError
		if errors.As(err, &e) {
			c = e.code
		}
		if code == 0 || code == exitPartial {
			code = c
		}
	}
	if code == 0 {
		return nil
	}
	return &exitError{code: code}
}

// complain prints an error, unless the report of the run said it already.
func (m *monitor) complain(program string, err error) {
	if text := strings.TrimSpace(err.Error()); text != "" {
		fmt.Fprintf(m.err, "Program %s: %s\n", program, text)
	}
}

func (m *monitor) loop(ctx context.Context, programs []string) error {
	for {
		var next time.Time
		for _, p := range programs {
			j, err := m.latest(ctx, p)
			start := time.Now()
			due := j.CreatedAt.Add(m.every)
			if err != nil {
				due = start.Add(m.every)
			} else if !j.State.Finished() || !start.Before(due) {
				err = m.check(ctx, p)
				due = start.Add(m.every)
			}
			if ctx.Err() != nil {
				return err
			}
			if err != nil {
				m.complain(p, err)
			}
			if next.IsZero() || due.Before(next) {
				next = due
			}
		}
		if !m.wait(ctx, next) {
			return nil // nothing was interrupted
		}
	}
}

// wait sleeps in short steps, because the timer stands still while a computer
// is suspended. It reports whether it waited to the end.
func (m *monitor) wait(ctx context.Context, until time.Time) bool {
	if time.Now().Before(until) {
		fmt.Fprintf(m.err, "Next run at %s. Stop with Ctrl+C.\n", until.Local().Format("2006-01-02 15:04"))
	}
	for {
		left := time.Until(until.Round(0)) // by the wall clock
		if left <= 0 {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(left, time.Minute)):
		}
	}
}

// cycle is what one check of a program gives, as JSON.
type cycle struct {
	Program string       `json:"program"`
	Report  *runReport   `json:"report"`
	Changes *diff.Result `json:"changes"` // null without an earlier run
}

// check repeats a program's latest run, or continues it if it is unfinished,
// and reports what changed.
func (m *monitor) check(ctx context.Context, program string) error {
	return m.withStore(ctx, func(s store.Store) error {
		last, err := latestJob(ctx, s, program)
		if err != nil {
			return err
		}
		of := m.output // a copy, because the last run's choices are added to it
		opts, err := of.resume(m.cfg, last.Output)
		if err != nil {
			return err
		}
		output, err := of.output(opts)
		if err != nil {
			return err
		}
		job, e, err := m.prepare(ctx, s, last, output)
		if err != nil {
			return m.failed(ctx, program, err)
		}
		rep, runErr := m.execute(ctx, s, e, job, opts, of.noExport)
		if rep == nil {
			return runErr
		}
		if !m.json {
			m.printReport(*rep)
		}
		out := cycle{Program: program, Report: rep}
		switch {
		case rep.State == model.JobFailed:
			runErr = errors.Join(runErr, m.send(ctx, notify.Message{Title: "ORCA: the run of " + program + " failed",
				Lines: []string{"No task of " + job.ID + " succeeded. See: orca jobs status " + job.ID}, Data: out}))
		case rep.State.Finished() && rep.State != model.JobCancelled:
			var err error
			if out.Changes, err = m.changes(ctx, s, job); err != nil {
				return errors.Join(runErr, err)
			}
			if m.keep > 0 {
				runErr = errors.Join(runErr, m.clean(ctx, s, program))
			}
		}
		if m.json {
			// One line per program, so that a reader can follow.
			b, err := json.Marshal(out)
			if err == nil {
				_, err = fmt.Fprintf(m.out, "%s\n", b)
			}
			return errors.Join(err, runErr)
		}
		return runErr
	})
}

// prepare returns the job to run: the last one if it is unfinished, otherwise
// a new one like it.
func (m *monitor) prepare(ctx context.Context, s store.Store, last model.Job, output model.JobOutput) (model.Job, *engine.Engine, error) {
	req, err := m.engine(s, nil).Repeat(ctx, last)
	if err != nil {
		return last, nil, err
	}
	runner, err := m.detect(ctx, req.Profile.Tools)
	if err != nil {
		return last, nil, err
	}
	e := m.engine(s, runner)
	if !last.State.Finished() {
		fmt.Fprintf(m.err, "Continuing %s of program %s\n", last.ID, last.Program)
		if last.State != model.JobRunning && !output.NoExport {
			err = s.SetOutput(ctx, last.Seq, output)
		}
		return last, e, err
	}
	req.Output = output
	job, checked, err := e.Create(ctx, req)
	m.reportRejected(req.Program, checked, output.NoExport, output.Formats)
	if errors.Is(err, engine.ErrNoTargets) {
		return last, nil, &exitError{exitScope, err}
	}
	if err == nil && !m.json {
		fmt.Fprintf(m.err, "Started %s for program %s, like %s\n", job.ID, last.Program, last.ID)
	}
	return job, e, err
}

// failed reports a run that could not start. Nobody may be watching.
func (m *monitor) failed(ctx context.Context, program string, err error) error {
	return errors.Join(err, m.send(ctx, notify.Message{Title: "ORCA: the run of " + program + " could not start", Lines: []string{err.Error()}}))
}

func (m *monitor) send(ctx context.Context, msg notify.Message) error {
	if m.hook == nil || ctx.Err() != nil {
		return nil
	}
	return m.hook.Send(ctx, msg)
}

// changes compares a finished run with the one before it, prints the result
// and sends a message if something changed.
func (m *monitor) changes(ctx context.Context, s store.Store, job model.Job) (*diff.Result, error) {
	job, err := s.Job(ctx, job.ID)
	if err != nil {
		return nil, err
	}
	from, err := diff.Previous(ctx, s, job)
	if err != nil {
		return nil, err
	}
	if from == nil {
		fmt.Fprintf(m.err, "This is the first finished run of %s. The next one is compared with it.\n", job.Program)
		return nil, nil
	}
	r, err := diff.Compare(ctx, s, *from, job, diff.Options{Scorer: m.scorer})
	if err != nil {
		return nil, err
	}
	lines := r.News(m.cfg.Notify.MinScore, m.limit)
	r.Shorten(m.limit)
	if !m.json {
		fmt.Fprintln(m.out)
		if err := r.Text(m.out); err != nil {
			return nil, err
		}
	}
	if len(lines) == 0 {
		return r, nil
	}
	lines = append(lines, fmt.Sprintf("Details: orca results diff --from %s --to %s", from.ID, job.ID))
	return r, m.send(ctx, notify.Message{Title: fmt.Sprintf("ORCA: %s changed", job.Program), Lines: lines, Data: r})
}

// clean deletes the oldest runs of a program.
func (m *monitor) clean(ctx context.Context, s store.Store, program string) error {
	jobs, err := s.Jobs(ctx, program, 1<<30)
	if err != nil || len(jobs) <= m.keep {
		return err
	}
	var gone []string
	for _, j := range jobs[m.keep:] { // newest first
		if err := m.deleteJob(ctx, s, j); err != nil {
			return err
		}
		gone = append(gone, j.ID)
	}
	fmt.Fprintf(m.err, "Deleted from the database, because of --keep: %s\n", strings.Join(gone, ", "))
	return nil
}
