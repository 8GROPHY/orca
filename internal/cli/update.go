package cli

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/update"
)

func (a *app) update(cmd *cobra.Command) error {
	v, commit := version()
	r, err := update.Run(cmd.Context(), v, commit, a.err)
	if err != nil {
		return fmt.Errorf("nothing was updated: %w", err)
	}
	if a.json {
		return a.printJSON(r)
	}
	var text string
	switch {
	case r.Updated:
		news := update.Site + "/releases/tag/v" + r.Latest
		if !r.Release {
			news = update.Site + "/blob/main/CHANGELOG.md"
		}
		text = fmt.Sprintf("ORCA is updated from %s to %s.\nProgram:  %s\nChanges:  %s", r.From, r.Latest, r.Path, news)
	case !r.Release:
		text = fmt.Sprintf("ORCA %s is up to date. There is no release yet; this is the newest state of the main branch.", r.From)
	case r.Newer:
		text = fmt.Sprintf("ORCA %s is newer than the latest release, %s. Nothing was changed.", r.From, r.Latest)
	default:
		text = fmt.Sprintf("ORCA %s is up to date.", r.From)
	}
	_, err = fmt.Fprintln(a.out, text)
	return err
}

// longUpdate accepts -update for --update, because the crawlers and other
// reconnaissance tools write it with one dash.
func longUpdate(root *cobra.Command, args []string) []string {
	if cmd, _, err := root.Find(args); err != nil || cmd != root {
		return args
	}
	args = slices.Clone(args)
	for i, arg := range args {
		if arg == "-update" {
			args[i] = "--update"
		}
	}
	return args
}
