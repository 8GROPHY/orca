package cli

import (
	"cmp"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
)

func (a *app) auditCmd() *cobra.Command {
	var run string
	var limit int
	cmd := &cobra.Command{
		Use: "audit", Short: "Show the audit log, newest first", Args: cobra.NoArgs,
		Long: `Show the audit log, newest first.

It records scope changes, the start and end of runs, requests to cancel, and
how many requests the scope proxy refused for each task and why.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			return a.withStore(ctx, func(s store.Store) error {
				if run != "" {
					if _, err := s.Job(ctx, run); err != nil {
						return err
					}
				}
				events, err := s.AuditEvents(ctx, run, limit)
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(append([]model.AuditEvent{}, events...))
				}
				return a.table("TIME\tRUN\tEVENT\tDETAIL", func(w io.Writer) {
					for _, e := range events {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.At.Local().Format("2006-01-02 15:04:05"), cmp.Or(e.Run, "-"), e.Event, e.Detail)
					}
				})
			})
		},
	}
	cmd.Flags().StringVar(&run, "run", "", "only this run")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum number of events")
	return cmd
}
