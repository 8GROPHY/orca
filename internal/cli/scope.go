package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scopefile"
	"github.com/8GROPHY/orca/internal/store"
)

func (a *app) importCmd(program *string) *cobra.Command {
	var replace, dryRun, bounty bool
	cmd := &cobra.Command{
		Use: "import FILE", Short: "Read the scope from a file of a bug bounty platform", Args: cobra.ExactArgs(1),
		Long: `Read the scope from a file of a bug bounty platform, or from standard input
with -. ORCA recognizes the format:

  HackerOne     the CSV file that a program's scope page offers for download
  Burp Suite    a project configuration (JSON), which several platforms offer
  text          one rule per line, as for "orca scope add"; ! marks exclusions

The program is created if it does not exist. Rules are added to its scope;
--replace makes the scope exactly what the file says.

Assets that are not websites, and entries that ORCA's rules cannot express, are
skipped and listed. An exclusion that ORCA cannot express is an error, and then
nothing is imported. Compare the result with the program's page before you
start: a file can be out of date, and instructions in prose are not in it.`,
		Example: `  orca scope import --program example-program --dry-run scope.csv
  orca scope import --program example-program --bounty-only scope.csv
  orca scope import --program example-program --replace burp.json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := config.ValidName(*program); err != nil {
				return &exitError{exitUsage, err}
			}
			f, err := a.readScope(args[0], scopefile.Options{BountyOnly: bounty})
			if err != nil {
				return &exitError{exitUsage, fmt.Errorf("%s: %w", args[0], err)}
			}
			return a.withStore(cmd.Context(), func(s store.Store) error {
				return a.importScope(cmd.Context(), s, *program, f, replace, dryRun)
			})
		},
	}
	cmd.Flags().BoolVar(&replace, "replace", false, "remove the rules that are not in the file")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would change and change nothing")
	cmd.Flags().BoolVar(&bounty, "bounty-only", false, "leave out assets that pay no bounty (HackerOne)")
	return cmd
}

func (a *app) readScope(path string, o scopefile.Options) (*scopefile.File, error) {
	if path == "-" {
		return scopefile.Read(a.in, o)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scopefile.Read(f, o)
}

// imported is the outcome of an import, as JSON.
type imported struct {
	Program  string `json:"program"`
	Revision int    `json:"scope_revision"` // 0 for a program that does not exist
	DryRun   bool   `json:"dry_run"`
	*scopefile.File
	Added   []model.ScopeRule `json:"added"`
	Removed []model.ScopeRule `json:"removed"`
}

func (a *app) importScope(ctx context.Context, s store.Store, name string, f *scopefile.File, replace, dryRun bool) error {
	p, err := s.Program(ctx, name)
	exists := !errors.Is(err, store.ErrNotFound)
	if err != nil && exists {
		return err
	}
	var current []model.ScopeRule
	if exists {
		rev, err := s.Scope(ctx, p.ID, 0)
		if err != nil {
			return err
		}
		current = rev.Rules
	}
	out := imported{Program: name, Revision: p.Revision, DryRun: dryRun, File: f, Added: missing(current, f.Rules), Removed: []model.ScopeRule{}}
	rules := append(slices.Clone(current), out.Added...)
	if replace {
		rules, out.Removed = f.Rules, missing(f.Rules, current)
	}
	if !dryRun && len(out.Added)+len(out.Removed) > 0 {
		if !exists {
			if p, err = s.CreateProgram(ctx, name); err != nil {
				return err
			}
		}
		if out.Revision, err = s.SetScope(ctx, p.ID, rules); err != nil {
			return err
		}
		if err := s.Audit(ctx, "", "scope_changed", fmt.Sprintf("program=%s revision=%d rules=%d imported from: %s", name, out.Revision, len(rules), f.Format)); err != nil {
			return err
		}
	}
	if a.json {
		return a.printJSON(out)
	}
	return a.printImport(out, len(rules))
}

// missing returns the rules of b that a does not have.
func missing(a, b []model.ScopeRule) []model.ScopeRule {
	out := []model.ScopeRule{}
	for _, r := range b {
		if !slices.Contains(a, r) {
			out = append(out, r)
		}
	}
	return out
}

func (a *app) printImport(r imported, rules int) error {
	fmt.Fprintf(a.out, "Read %d rules from a %s.\n", len(r.Rules), r.Format)
	printRules(a.out, "+", r.Added)
	printRules(a.out, "-", r.Removed)
	for _, s := range r.Skipped {
		fmt.Fprintf(a.out, "  skipped %s: %s\n", s.Entry, s.Reason)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(a.out, "Note: %s\n", n)
	}
	switch {
	case len(r.Added)+len(r.Removed) == 0:
		fmt.Fprintf(a.out, "The scope of program %s already says that.\n", r.Program)
	case r.DryRun:
		fmt.Fprintln(a.out, "This was a dry run. Nothing has changed.")
	default:
		fmt.Fprintf(a.out, "Program %s is at scope revision %d with %d rules.\n", r.Program, r.Revision, rules)
	}
	return nil
}

func printRules(w io.Writer, sign string, rules []model.ScopeRule) {
	for _, r := range rules {
		fmt.Fprintf(w, "  %s %s %s\n", sign, action(r), r.Pattern)
	}
}

func action(r model.ScopeRule) string {
	if r.Exclude {
		return "exclude"
	}
	return "include"
}

func (a *app) historyCmd(program *string) *cobra.Command {
	return &cobra.Command{
		Use: "history", Short: "Show how the scope changed", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				p, err := s.Program(cmd.Context(), *program)
				if err != nil {
					return err
				}
				revs, err := s.ScopeRevisions(cmd.Context(), p.ID)
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(append([]model.ScopeRevision{}, revs...))
				}
				var before []model.ScopeRule
				for _, r := range revs {
					fmt.Fprintf(a.out, "Revision %d, %s, %d rules\n", r.Revision, r.CreatedAt.Local().Format("2006-01-02 15:04"), len(r.Rules))
					printRules(a.out, "+", missing(before, r.Rules))
					printRules(a.out, "-", missing(r.Rules, before))
					before = r.Rules
				}
				return nil
			})
		},
	}
}
