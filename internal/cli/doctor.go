package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/store"
)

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
