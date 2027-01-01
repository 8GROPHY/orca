package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/source"
	"github.com/8GROPHY/orca/internal/urlx"
)

// keysFile is the place for keys that work in every folder.
func keysFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "orca", "keys.env")
}

// sources sets up the external sources as the configuration says. change, if
// there is one, can adapt the settings.
func (a *app) sources(change func(*source.Config)) (*source.Runner, error) {
	own, _ := version()
	c := a.cfg.Sources
	cfg := source.Config{Agent: "orca/" + own, Getenv: os.Getenv, Disabled: c.Disabled, Limit: c.Limit, Timeout: time.Duration(c.Timeout),
		Every: map[string]time.Duration{}}
	for name, d := range c.Every {
		cfg.Every[name] = time.Duration(d)
	}
	for _, s := range c.Custom {
		cfg.Custom = append(cfg.Custom, source.CustomSource{Name: s.Name, URL: s.URL, Headers: s.Headers, Every: time.Duration(s.Every)})
	}
	files := []source.KeyFile{{Path: ".env", Shared: true}}
	if f := keysFile(); f != "" {
		files = append(files, source.KeyFile{Path: f})
	}
	if c.KeysFile != "" {
		path := c.KeysFile
		if rest, ok := strings.CutPrefix(path, "~/"); ok {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			path = filepath.Join(home, rest)
		}
		files = []source.KeyFile{{Path: path, Required: true}}
	}
	var err error
	if cfg.Keys, err = source.LoadKeys(cfg.Names(), os.Getenv, files...); err != nil {
		return nil, err
	}
	if change != nil {
		change(&cfg)
	}
	return source.New(cfg)
}

// chooseSources returns the names of the sources to ask in a run, and how many
// can be asked now. Empty names stand for all.
func chooseSources(r *source.Runner, p config.Profile, only, without []string) ([]string, int, error) {
	names := p.Sources
	if len(only) > 0 {
		names = only
	}
	if len(without) > 0 {
		rest, err := r.Except(without, p.Tools)
		if err != nil {
			return nil, 0, err
		}
		if len(names) > 0 {
			chosen, err := r.Usable(names, p.Tools)
			if err != nil {
				return nil, 0, err
			}
			names = nil
			for _, s := range chosen {
				if slices.Contains(rest, s.Name) {
					names = append(names, s.Name)
				}
			}
		} else {
			names = rest
		}
		if len(names) == 0 {
			return nil, 0, errors.New("--exclude-sources leaves no source that can be asked")
		}
	}
	usable, err := r.Usable(names, p.Tools)
	if err != nil {
		return nil, 0, err
	}
	for _, s := range r.Sources() { // what was named has to work
		if missing := s.Missing(r.Keys()); len(missing) > 0 && slices.Contains(only, s.Name) && !slices.Contains(without, s.Name) {
			return nil, 0, fmt.Errorf("the source %s needs %s; see: orca sources list", s.Name, strings.Join(missing, " and "))
		}
	}
	if len(usable) == 0 {
		return nil, 0, fmt.Errorf("none of these sources can be asked without a key: %s; see: orca sources list", strings.Join(names, ", "))
	}
	return names, len(usable), nil
}

// printSources says how many sources a run asks.
func (a *app) printSources(r *source.Runner, asked int) {
	locked := 0
	for _, s := range r.Sources() {
		if len(s.Missing(r.Keys())) > 0 {
			locked++
		}
	}
	text := fmt.Sprintf("Asking %d of %d external sources.", asked, len(r.Sources()))
	if locked > 0 {
		text += " More answer with a key; see: orca sources list"
	}
	fmt.Fprintln(a.err, text)
	a.warnKeys(r)
}

func (a *app) warnKeys(r *source.Runner) {
	for _, w := range r.Keys().Warnings {
		fmt.Fprintln(a.err, "Warning:", w)
	}
}

// sourceSums adds up what each source gave in a run.
type sourceSums []model.SourceStats

// sumSources returns nil if the run asked no source.
func sumSources(tasks []model.Task) sourceSums {
	var out sourceSums
	// The worst outcome stands for all questions to a source.
	rank := []string{source.StateNothing, source.StateAnswered, source.StatePartial, source.StateLeftOut, source.StateFailed}
	for _, t := range tasks {
		if t.Tool == adapter.OSINT && out == nil {
			out = sourceSums{}
		}
		for _, s := range t.Stats.Sources {
			i := slices.IndexFunc(out, func(o model.SourceStats) bool { return o.Name == s.Name })
			if i < 0 {
				out = append(out, s)
				continue
			}
			o := &out[i]
			o.URLs, o.Hosts, o.OnlyHere, o.Requests, o.DurationMS = o.URLs+s.URLs, o.Hosts+s.Hosts, o.OnlyHere+s.OnlyHere, o.Requests+s.Requests, o.DurationMS+s.DurationMS
			if slices.Index(rank, s.State) > slices.Index(rank, o.State) {
				o.State, o.Error = s.State, s.Error
			}
		}
	}
	slices.SortFunc(out, func(a, b model.SourceStats) int {
		return cmp.Or(cmp.Compare(b.URLs+b.Hosts, a.URLs+a.Hosts), strings.Compare(a.Name, b.Name))
	})
	return out
}

func (l sourceSums) String() string {
	found, failed := 0, 0
	for _, s := range l {
		if s.URLs+s.Hosts > 0 {
			found++
		}
		if s.State == source.StateFailed || s.State == source.StateLeftOut {
			failed++
		}
	}
	return fmt.Sprintf("%d asked, %d knew something, %d failed", len(l), found, failed)
}

const sourceHeader = "SOURCE\tRESULT\tURLS\tHOSTS\tONLY HERE\tTIME\tNOTE"

func (l sourceSums) rows(w io.Writer) {
	for _, s := range l {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\t%s\n", s.Name, strings.ReplaceAll(s.State, "_", " "), s.URLs, s.Hosts, s.OnlyHere,
			(time.Duration(s.DurationMS) * time.Millisecond).Round(100*time.Millisecond), s.Error)
	}
}

func (a *app) sourcesCmd() *cobra.Command {
	return group("sources", "List and test external data sources and their keys", a.sourcesListCmd(), a.sourcesCheckCmd(), a.sourcesTemplateCmd())
}

func (a *app) sourcesListCmd() *cobra.Command {
	type key struct {
		Name     string `json:"name"`
		Optional bool   `json:"optional"`
		Set      bool   `json:"set"`
		From     string `json:"from,omitempty"`
	}
	type row struct {
		Name     string `json:"name"`
		Title    string `json:"title"`
		Category string `json:"category"`
		Site     string `json:"site"`
		Finds    string `json:"finds"`
		Note     string `json:"note,omitempty"`
		Usable   bool   `json:"usable"`
		Keys     []key  `json:"keys"`
	}
	var usable, missing bool
	cmd := &cobra.Command{
		Use: "list", Short: "List all external sources and whether their keys are set", Args: cobra.NoArgs,
		Long: `List all external sources and whether their keys are set. It shows the names of
the variables and never a key.

ORCA takes keys from the environment, from .env in the current folder and from
keys.env in its configuration folder, in this order. With sources.keys_file in
the configuration or ORCA_KEYS_FILE, it reads only that file instead of the two.`,
		Example: `  orca sources list
  orca sources list --missing
  orca sources list --json`,
		RunE: func(*cobra.Command, []string) error {
			r, err := a.sources(nil)
			if err != nil {
				return &exitError{exitUsage, err}
			}
			rows, ready := []row{}, 0
			for _, s := range r.Sources() {
				x := row{s.Name, s.Title, string(s.Category), s.Site, s.Finds, s.Note, len(s.Missing(r.Keys())) == 0, []key{}}
				for _, k := range s.Keys {
					x.Keys = append(x.Keys, key{k.Env, k.Optional, r.Keys().Get(k.Env) != "", r.Keys().Origin(k.Env)})
				}
				if x.Usable {
					ready++
				}
				if (!usable || x.Usable) && (!missing || slices.ContainsFunc(x.Keys, func(k key) bool { return !k.Set })) {
					rows = append(rows, x)
				}
			}
			if a.json {
				return a.printJSON(rows)
			}
			a.warnKeys(r)
			err = a.table("SOURCE\tCATEGORY\tSTATUS\tKEY\tKNOWS", func(w io.Writer) {
				for _, x := range rows {
					status, names := "ready", "not needed"
					if !x.Usable {
						status = "needs a key"
					}
					if len(x.Keys) > 0 {
						var parts []string
						for _, k := range x.Keys {
							text := k.Name
							switch {
							case k.Set:
								text += " (set)"
							case k.Optional:
								text += " (optional)"
							}
							parts = append(parts, text)
						}
						names = strings.Join(parts, ", ")
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.Name, x.Category, status, names, x.Finds)
				}
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "\n%d of %d sources are ready. ", ready, len(r.Sources()))
			if f := cmp.Or(a.cfg.Sources.KeysFile, keysFile()); f != "" {
				fmt.Fprintf(a.out, "Put your keys into %s; to see all names: orca sources template\n", f)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&usable, "ready", false, "only sources that ORCA can ask now")
	f.BoolVar(&missing, "missing", false, "only sources with a key that is not set")
	return cmd
}

func (a *app) sourcesCheckCmd() *cobra.Command {
	var domain string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use: "check [SOURCE...]", Short: "Ask sources about a domain to test them and their keys", Args: cobra.ArbitraryArgs,
		Long: `Ask sources about a domain to test them and their keys. Without a name, it asks
all sources that are ready. It stores nothing and never contacts the domain.

Each source is asked as in a run, but stops after 500 findings. That counts
against your quota there.`,
		Example: `  orca sources check
  orca sources check virustotal shodan
  orca sources check certificates --domain example.org`,
		RunE: func(cmd *cobra.Command, names []string) error {
			host, err := urlx.NormalizeHost(domain)
			if err != nil || !urlx.IsPublic(host) {
				return usageError("--domain needs a public domain name, got %q", domain)
			}
			r, err := a.sources(func(c *source.Config) { c.Limit, c.Timeout = 500, timeout })
			if err != nil {
				return &exitError{exitUsage, err}
			}
			if _, _, err := chooseSources(r, config.Profile{}, names, nil); err != nil {
				return &exitError{exitUsage, err}
			}
			if !a.json {
				a.warnKeys(r)
				fmt.Fprintf(a.err, "Asking about %s, for at most %s.\n", host, timeout)
			}
			stats, err := r.Ask(cmd.Context(), source.Question{Domain: host, Subdomains: true, Names: names}, func(source.Finding) error { return nil })
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return &exitError{exitInterrupted, err}
				}
				return err
			}
			if a.json {
				err = a.printJSON(stats)
			} else {
				err = a.table(sourceHeader, sourceSums(stats).rows)
			}
			if err == nil && slices.ContainsFunc(stats, func(s model.SourceStats) bool { return s.State == source.StateFailed }) {
				return &exitError{code: exitFailure}
			}
			return err
		},
	}
	f := cmd.Flags()
	// Some services refuse questions about example.com itself.
	f.StringVar(&domain, "domain", "iana.org", "domain to ask about")
	f.DurationVar(&timeout, "timeout", time.Minute, "time limit for each source")
	return cmd
}

func (a *app) sourcesTemplateCmd() *cobra.Command {
	return &cobra.Command{
		Use: "template", Short: "Print a file with the names of all keys, to fill in", Args: cobra.NoArgs,
		Long:    "Print a file with the names of all keys, to fill in. It is sorted by category and\nsource, says where to get each key, and never contains one of yours.",
		Example: "  orca sources template > .env",
		RunE: func(*cobra.Command, []string) error {
			r, err := a.sources(nil)
			if err != nil {
				return &exitError{exitUsage, err}
			}
			_, err = fmt.Fprint(a.out, source.Template(r.Sources()))
			return err
		},
	}
}
