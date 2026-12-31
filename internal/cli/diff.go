package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/diff"
	"github.com/8GROPHY/orca/internal/store"
)

func (a *app) diffCmd() *cobra.Command {
	var program, from, to, part string
	var ff filterFlags
	var limit int
	var secrets bool
	cmd := &cobra.Command{
		Use: "diff", Short: "Compare two runs of a program", Args: cobra.NoArgs,
		Long: `Compare two runs of a program: new and changed hosts and endpoints, scripts with
other content, addresses that are new in code, and what was not found again.

By default it compares the latest finished run with the one before it, and
prefers one that had the same targets and settings. Notes say when the runs are
not quite comparable. What was not found again is not necessarily gone.`,
		Example: `  orca results diff
  orca results diff --program example-program --min-score 30
  orca results diff --from RUN_ID --to RUN_ID --limit 0
  orca results diff --list new > new-endpoints.txt`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageError("--limit must not be negative")
			}
			if part != "" && !slices.Contains(diff.Parts, part) {
				return usageError("--list must be one of %s, got %q", strings.Join(diff.Parts, ", "), part)
			}
			if err := ff.check(); err != nil {
				return err
			}
			if (a.json || part != "") && !cmd.Flags().Changed("limit") {
				limit = 0
			}
			return a.withStore(cmd.Context(), func(s store.Store) error {
				return a.diff(cmd.Context(), s, program, from, to, part, diff.Options{Filter: ff.f.Filter, MinScore: ff.f.MinScore,
					Limit: limit, Scorer: a.scorer, IncludeSecrets: secrets})
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&program, "program", "", "compare the latest runs of this program")
	f.StringVar(&from, "from", "", "ID of the earlier run")
	f.StringVar(&to, "to", "", "ID of the later run")
	f.StringVar(&ff.f.Domain, "domain", "", "only this registered domain")
	f.StringVar(&ff.f.Host, "host", "", "only this hostname")
	f.IntVar(&ff.f.MinScore, "min-score", 0, "only endpoints with at least this score")
	f.IntVar(&limit, "limit", 20, "show at most this many of each kind; 0 shows all (default with --json and --list)")
	f.StringVar(&part, "list", "", "print only the addresses of one kind, for other tools: "+strings.Join(diff.Parts, ", "))
	f.BoolVar(&secrets, "include-secrets", false, "print credentials and sensitive parameter values in plain text")
	return cmd
}

func (a *app) diff(ctx context.Context, s store.Store, program, from, to, part string, o diff.Options) error {
	if program != "" {
		if _, err := s.Program(ctx, program); err != nil {
			return err
		}
	}
	x, y, err := diff.Pick(ctx, s, program, from, to)
	if err != nil {
		return err
	}
	r, err := diff.Compare(ctx, s, x, y, o)
	switch {
	case err != nil:
		return err
	case part != "":
		for _, line := range r.List(part) {
			if _, err := fmt.Fprintln(a.out, line); err != nil {
				return err
			}
		}
		return nil
	case a.json:
		return a.printJSON(r)
	}
	return r.Text(a.out)
}
