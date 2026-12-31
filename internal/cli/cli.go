// Package cli implements the orca command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/store"
)

// Version is set at build time with -ldflags "-X github.com/8GROPHY/orca/internal/cli.Version=…".
var Version = "0.1.0-dev"

// Exit codes. Documented in docs/SPEC.md section 11.
const (
	exitFailure     = 1
	exitUsage       = 2
	exitPartial     = 3
	exitScope       = 4
	exitInterrupted = 130
)

type exitError struct {
	code int
	err  error // nil when the outcome was already reported
}

func (e *exitError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}
func (e *exitError) Unwrap() error { return e.err }

func usageError(format string, a ...any) error {
	return &exitError{exitUsage, fmt.Errorf(format, a...)}
}

type app struct {
	in         io.Reader
	out, err   io.Writer
	configPath string
	dataDir    string
	logLevel   string
	json       bool

	cfg config.Config
	log *slog.Logger
}

// Main runs the command line and returns the exit code.
func Main(args []string, in io.Reader, out, errOut io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal, restore the default so a second one ends ORCA
	// at once. The job then becomes resumable when its lease expires.
	context.AfterFunc(ctx, stop)
	a := &app{in: in, out: out, err: errOut}
	root := a.root()
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	code := exitFailure
	var ee *exitError
	if errors.As(err, &ee) {
		code = ee.code
	}
	if msg := err.Error(); msg != "" {
		fmt.Fprintln(errOut, "orca:", msg)
	}
	return code
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use:           "orca",
		Short:         "Attack surface reconnaissance for authorized security assessments",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.load(cmd)
		},
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{exitUsage, err} })
	pf := root.PersistentFlags()
	pf.StringVar(&a.configPath, "config", "", "configuration file (default $ORCA_CONFIG)")
	pf.StringVar(&a.dataDir, "data-dir", "", "database directory")
	pf.StringVar(&a.logLevel, "log-level", "", "debug, info, warn or error")
	pf.BoolVar(&a.json, "json", false, "print JSON on the terminal; to write JSON files, use --format json")
	root.AddCommand(a.programCmd(), a.scopeCmd(), a.reconCmd(), a.jobsCmd(), a.resultsCmd(), a.doctorCmd(), a.versionCmd())
	return root
}

func (a *app) load(cmd *cobra.Command) error {
	path := a.configPath
	if path == "" {
		path = os.Getenv("ORCA_CONFIG")
	}
	cfg, err := config.Load(path, os.Getenv)
	if err != nil {
		return &exitError{exitUsage, err}
	}
	if a.dataDir != "" {
		cfg.DataDir = a.dataDir
	}
	if a.logLevel != "" {
		cfg.LogLevel = a.logLevel
	}
	a.cfg = cfg
	if err := a.cfg.Validate(); err != nil {
		return &exitError{exitUsage, err}
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		return err
	}
	opts := &slog.HandlerOptions{Level: level}
	if a.json {
		a.log = slog.New(slog.NewJSONHandler(cmd.ErrOrStderr(), opts))
	} else {
		a.log = slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), opts))
	}
	return nil
}

func (a *app) dbPath() string { return filepath.Join(a.cfg.DataDir, "orca.db") }

// withStore opens the database for the duration of fn.
func (a *app) withStore(ctx context.Context, fn func(store.Store) error) (err error) {
	s, err := store.OpenSQLite(ctx, a.dbPath())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	return fn(s)
}

func (a *app) printJSON(v any) error {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (a *app) table(header string, rows func(w io.Writer)) error {
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, header)
	rows(w)
	return w.Flush()
}

// group is a command that only holds subcommands.
func group(use, short string, subs ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	c.AddCommand(subs...)
	return c
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the ORCA version", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		commit := ""
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					commit = s.Value
				}
			}
		}
		if a.json {
			return a.printJSON(map[string]string{"version": Version, "commit": commit})
		}
		_, err := fmt.Fprintf(a.out, "orca %s %.12s\n", Version, commit)
		return err
	}}
}
