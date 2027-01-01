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
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/banner"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/update"
)

// Version is set at build time with -ldflags "-X github.com/8GROPHY/orca/internal/cli.Version=…".
// Without it, version uses what the Go toolchain recorded.
var Version string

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

	cfg    config.Config
	scorer *intel.Scorer
	log    *slog.Logger

	started bool // the command line was understood and a command began
}

// Main runs the command line and returns the exit code.
func Main(args []string, in io.Reader, out, errOut io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal, restore the default so a second one ends ORCA
	// at once. The job then becomes resumable when its lease expires.
	context.AfterFunc(ctx, stop)
	update.Cleanup()
	a := &app{in: in, out: out, err: errOut}
	root := a.root()
	root.SetArgs(longUpdate(root, args))
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	if wantsBanner(args, os.Getenv) {
		v, _ := version()
		banner.Show(errOut, v)
	}
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	code := exitFailure
	var ee *exitError
	if errors.As(err, &ee) {
		code = ee.code
	} else if !a.started {
		code = exitUsage // such as an unknown command or a missing argument
	}
	if msg := strings.TrimSpace(err.Error()); msg != "" {
		fmt.Fprintln(errOut, "orca:", msg)
		if ee == nil && !a.started {
			fmt.Fprintf(errOut, "Run '%s --help' for usage.\n", cmd.CommandPath())
		}
	}
	return code
}

// wantsBanner reads --no-banner itself, because the banner comes before
// anything that the command line can cause, such as an error or the help.
func wantsBanner(args []string, getenv func(string) string) bool {
	if getenv("ORCA_NO_BANNER") != "" {
		return false
	}
	// Shells run these on their own, when they start or at the Tab key.
	if len(args) > 0 && (args[0] == "completion" || strings.HasPrefix(args[0], "__complete")) {
		return false
	}
	for _, arg := range args {
		name, value, given := strings.Cut(arg, "=")
		if name == "--" {
			break
		}
		if name == "--no-banner" {
			off, err := strconv.ParseBool(value)
			return given && err == nil && !off
		}
	}
	return true
}

func (a *app) root() *cobra.Command {
	var updates bool
	root := &cobra.Command{
		Use:           "orca",
		Short:         "Attack surface reconnaissance for authorized security assessments",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd == cmd.Root() {
				return nil // an update has to work with a configuration that this version does not understand
			}
			return a.load(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if updates {
				return a.update(cmd)
			}
			return cmd.Help()
		},
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{exitUsage, err} })
	pf := root.PersistentFlags()
	pf.StringVar(&a.configPath, "config", "", "configuration file (default $ORCA_CONFIG)")
	pf.StringVar(&a.dataDir, "data-dir", "", "database directory")
	pf.StringVar(&a.logLevel, "log-level", "", "debug, info, warn or error")
	pf.BoolVar(&a.json, "json", false, "print JSON on the terminal; to write JSON files, use --format json")
	pf.Bool("no-banner", false, "do not show the orca at the start") // read by wantsBanner
	root.Flags().BoolVar(&updates, "update", false, "update ORCA itself to the latest release")
	root.AddCommand(a.programCmd(), a.scopeCmd(), a.reconCmd(), a.jobsCmd(), a.monitorCmd(), a.resultsCmd(), a.sourcesCmd(), a.auditCmd(), a.doctorCmd(), a.versionCmd())
	root.Version = versionLine()
	root.SetVersionTemplate("{{.Version}}\n")
	a.watch(root)
	return root
}

// watch notes when a command starts. Every error before that is about the
// command line.
func (a *app) watch(cmd *cobra.Command) {
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			a.started = true
			return run(cmd, args)
		}
	}
	for _, c := range cmd.Commands() {
		a.watch(c)
	}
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
	if a.scorer, err = intel.NewScorer(cfg.Scoring); err != nil {
		return &exitError{exitUsage, fmt.Errorf("config %s: %w", path, err)}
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

// version returns the version and, if known, the commit of this build.
func version() (version, commit string) {
	version = Version
	if bi, ok := debug.ReadBuildInfo(); ok {
		if version == "" && bi.Main.Version != "(devel)" {
			version = strings.TrimPrefix(bi.Main.Version, "v") // go install module@version
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				commit = s.Value
			}
		}
	}
	if version == "" {
		version = "dev"
	}
	return version, commit
}

func versionLine() string {
	v, commit := version()
	return strings.TrimSpace(fmt.Sprintf("orca %s %.12s", v, commit))
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the ORCA version", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		if a.json {
			v, commit := version()
			return a.printJSON(map[string]string{"version": v, "commit": commit})
		}
		_, err := fmt.Fprintln(a.out, versionLine())
		return err
	}}
}
