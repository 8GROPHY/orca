package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

func (a *app) programCmd() *cobra.Command {
	create := &cobra.Command{
		Use: "create NAME", Short: "Create a bug bounty program", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := config.ValidName(args[0]); err != nil {
				return &exitError{exitUsage, err}
			}
			return a.withStore(cmd.Context(), func(s store.Store) error {
				p, err := s.CreateProgram(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(p)
				}
				fmt.Fprintf(a.out, "Created program %s. Nothing is in scope yet. Add rules with:\n  orca scope add --program %s --include example.com --include '*.example.com'\n", p.Name, p.Name)
				return nil
			})
		},
	}
	list := &cobra.Command{
		Use: "list", Short: "List programs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				ps, err := s.Programs(cmd.Context())
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(append([]model.Program{}, ps...))
				}
				return a.table("PROGRAM\tSCOPE REVISION\tCREATED", func(w io.Writer) {
					for _, p := range ps {
						fmt.Fprintf(w, "%s\t%d\t%s\n", p.Name, p.Revision, p.CreatedAt.Local().Format("2006-01-02 15:04"))
					}
				})
			})
		},
	}
	return group("program", "Manage bug bounty programs", create, list)
}

func (a *app) scopeCmd() *cobra.Command {
	var program, file string
	var include, exclude []string

	edit := func(ctx context.Context, change func([]model.ScopeRule) ([]model.ScopeRule, error)) error {
		return a.withStore(ctx, func(s store.Store) error {
			p, err := s.Program(ctx, program)
			if err != nil {
				return err
			}
			rev, err := s.Scope(ctx, p.ID, 0)
			if err != nil {
				return err
			}
			rules, err := change(rev.Rules)
			if err != nil {
				return &exitError{exitUsage, err}
			}
			n, err := s.SetScope(ctx, p.ID, rules)
			if err != nil {
				return err
			}
			if err := s.Audit(ctx, "", "scope_changed", fmt.Sprintf("program=%s revision=%d rules=%d", p.Name, n, len(rules))); err != nil {
				return err
			}
			if a.json {
				return a.printJSON(map[string]any{"program": p.Name, "scope_revision": n})
			}
			fmt.Fprintf(a.out, "Program %s is at scope revision %d with %d rules.\n", p.Name, n, len(rules))
			return nil
		})
	}

	add := &cobra.Command{
		Use: "add", Short: "Add scope rules", Args: cobra.NoArgs,
		Long: `Add scope rules. Exclusions always win over inclusions.

Rule forms:
  example.com                 this host only, any port
  example.com:8443            this host and port
  *.example.com               all subdomains, but not example.com itself
  https://example.com/app     this scheme, host and port, /app and what is below
  https://example.com/app*    exclusions only: every path that starts with /app
  192.0.2.0/24                addresses; also permits private destinations

A --file has one rule per line. Lines starting with ! are exclusions.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var added []model.ScopeRule
			parse := func(text string, ex bool) error {
				r, err := scope.ParseRule(text, ex)
				if !ex {
					r, err = scope.ParseInclude(text)
				}
				added = append(added, model.ScopeRule{Pattern: r.Pattern, Exclude: ex})
				return err
			}
			var errs []error
			for _, s := range include {
				errs = append(errs, parse(s, false))
			}
			for _, s := range exclude {
				errs = append(errs, parse(s, true))
			}
			if file != "" {
				errs = append(errs, a.readLines(file, func(line string) error {
					text, ex := strings.CutPrefix(line, "!")
					return parse(text, ex)
				}))
			}
			if err := errors.Join(errs...); err != nil {
				return &exitError{exitUsage, err}
			}
			if len(added) == 0 {
				return usageError("nothing to add: use --include, --exclude or --file")
			}
			return edit(cmd.Context(), func(cur []model.ScopeRule) ([]model.ScopeRule, error) { return append(cur, added...), nil })
		},
	}
	add.Flags().StringArrayVar(&include, "include", nil, "rule to add to scope (repeatable)")
	add.Flags().StringArrayVar(&exclude, "exclude", nil, "rule to exclude (repeatable)")
	add.Flags().StringVar(&file, "file", "", "file with rules, or - for standard input")

	remove := &cobra.Command{
		Use: "remove RULE...", Short: "Remove scope rules", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return edit(cmd.Context(), func(cur []model.ScopeRule) ([]model.ScopeRule, error) {
				for _, arg := range args {
					n := len(cur)
					r, err := scope.ParseRule(arg, true) // exclusions have more forms
					if err != nil {
						return nil, err
					}
					if cur = slices.DeleteFunc(cur, func(x model.ScopeRule) bool { return x.Pattern == r.Pattern }); len(cur) == n {
						return nil, fmt.Errorf("no rule %q in the current scope", r.Pattern)
					}
				}
				return cur, nil
			})
		},
	}

	list := &cobra.Command{
		Use: "list", Short: "Show the current scope", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				p, err := s.Program(cmd.Context(), program)
				if err != nil {
					return err
				}
				rev, err := s.Scope(cmd.Context(), p.ID, 0)
				if err != nil {
					return err
				}
				if a.json {
					rev.Rules = append([]model.ScopeRule{}, rev.Rules...)
					return a.printJSON(rev)
				}
				return a.table("ACTION\tRULE", func(w io.Writer) {
					for _, r := range rev.Rules {
						fmt.Fprintf(w, "%s\t%s\n", action(r), r.Pattern)
					}
				})
			})
		},
	}

	check := &cobra.Command{
		Use: "check URL|HOST", Short: "Test whether a URL or host is in scope", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withStore(cmd.Context(), func(s store.Store) error {
				p, err := s.Program(cmd.Context(), program)
				if err != nil {
					return err
				}
				policy, _, err := engine.LoadPolicy(cmd.Context(), s, p.ID, 0)
				if err != nil {
					return err
				}
				var d scope.Decision
				if strings.Contains(args[0], "://") {
					u, err := urlx.Parse(args[0])
					if err != nil {
						return &exitError{exitUsage, err}
					}
					d = policy.CheckURL(u)
				} else {
					h, err := urlx.NormalizeHost(args[0])
					if err != nil {
						return &exitError{exitUsage, err}
					}
					d = policy.CheckHost(h)
				}
				if a.json {
					err = a.printJSON(d)
				} else {
					verdict := "OUT OF SCOPE"
					if d.Allowed {
						verdict = "in scope"
					}
					fmt.Fprintf(a.out, "%s: %s %s\n", verdict, d.Reason, d.Rule)
				}
				if err == nil && !d.Allowed {
					return &exitError{code: exitScope}
				}
				return err
			})
		},
	}

	g := group("scope", "Manage a program's authorized scope", add, a.importCmd(&program), remove, list, a.historyCmd(&program), check)
	for _, c := range g.Commands() {
		c.Flags().StringVar(&program, "program", "", "program name (required)")
		if err := c.MarkFlagRequired("program"); err != nil {
			panic(err) // programming error: the flag was defined above
		}
	}
	return g
}

// readLines calls fn for each non-empty, non-comment line of a file or stdin.
func (a *app) readLines(path string, fn func(string) error) error {
	r := a.in
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	sc := bufio.NewScanner(target.Text(r))
	var errs []error
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if err := fn(line); err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", n, err))
		}
	}
	return errors.Join(append(errs, sc.Err())...)
}
