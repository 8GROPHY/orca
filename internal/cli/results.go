package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/engine"
	"github.com/8GROPHY/orca/internal/export"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// runFlags choose a run.
type runFlags struct{ run, program string }

func (r *runFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&r.run, "run", "", "run ID (default: the latest run)")
	cmd.Flags().StringVar(&r.program, "program", "", "take the latest run of this program")
}

// job returns the chosen run. Without a run ID it is the latest one.
func (r *runFlags) job(ctx context.Context, s store.Store) (model.Job, error) {
	if r.run != "" {
		if r.program != "" {
			return model.Job{}, usageError("use either --run or --program")
		}
		return s.Job(ctx, r.run)
	}
	if r.program != "" {
		if _, err := s.Program(ctx, r.program); err != nil {
			return model.Job{}, err
		}
	}
	jobs, err := s.Jobs(ctx, r.program, 1)
	if err != nil {
		return model.Job{}, err
	}
	if len(jobs) == 0 {
		return model.Job{}, fmt.Errorf("there is no run yet; start one with: orca recon --target example.com")
	}
	return jobs[0], nil
}

// filterFlags choose URLs of a run.
type filterFlags struct{ f intel.Filter }

func (x *filterFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&x.f.Domain, "domain", "", "only this registered domain")
	f.StringVar(&x.f.Host, "host", "", "only this hostname")
	f.StringVar(&x.f.Tool, "tool", "", "only URLs found by this tool, or by orca itself")
	f.BoolVar(&x.f.JavaScript, "javascript", false, "only JavaScript resources")
	f.BoolVar(&x.f.Params, "parameterized", false, "only URLs with query parameters")
	f.StringSliceVar(&x.f.Statuses, "status", nil, "only answers with these status codes, such as 200,4xx or none")
	f.StringVar(&x.f.Match, "match", "", "only URLs that match this regular expression, in any case")
	f.StringSliceVar(&x.f.Groups, "group", nil, "only endpoints in these groups, such as admin,api")
	f.StringVar(&x.f.Param, "param", "", "only endpoints that take this parameter")
	f.StringSliceVar(&x.f.Tags, "tag", nil, "only endpoints with one of these tags, such as only-in-code")
	f.IntVar(&x.f.MinScore, "min-score", 0, "only endpoints with at least this score")
	f.BoolVar(&x.f.New, "new", false, "only endpoints that no earlier run of the program saw")
}

// check normalizes the filter and refuses one that cannot work.
func (x *filterFlags) check() error {
	for _, p := range []*string{&x.f.Domain, &x.f.Host} {
		if *p != "" {
			h, err := urlx.NormalizeHost(*p)
			if err != nil {
				return &exitError{exitUsage, err}
			}
			*p = h
		}
	}
	if t := x.f.Tool; t != "" && t != engine.InputSource && t != adapter.Builtin {
		if _, err := adapter.Get(t); err != nil {
			return &exitError{exitUsage, err}
		}
	}
	if err := x.f.Validate(); err != nil {
		return &exitError{exitUsage, err}
	}
	return nil
}

// read opens the database and calls fn with a reader for the chosen run.
func (a *app) read(cmd *cobra.Command, rf *runFlags, ff *filterFlags, fn func(ctx context.Context, in *intel.Reader) error) error {
	if err := ff.check(); err != nil {
		return err
	}
	return a.withStore(cmd.Context(), func(s store.Store) error {
		j, err := rf.job(cmd.Context(), s)
		if err != nil {
			return err
		}
		return fn(cmd.Context(), &intel.Reader{Store: s, Job: j, Filter: ff.f, Scorer: a.scorer})
	})
}

// matcher compiles an expression for --match. It is nil for an empty one.
func matcher(expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	re, err := regexp.Compile("(?i)" + expr)
	if err != nil {
		return nil, usageError("--match: %w", err)
	}
	return re, nil
}

const filterHelp = "\n\nWithout --run, it uses the latest run. All filters that you give have to match."

func (a *app) resultsCmd() *cobra.Command {
	return group("results", "Search, compare and export results", a.exportCmd(), a.urlsCmd(), a.topCmd(), a.diffCmd(), a.assetsCmd(), a.routesCmd(), a.treeCmd(), a.wordlistCmd(), a.openAPICmd())
}

func (a *app) exportCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var of outputFlags
	var force bool
	cmd := &cobra.Command{
		Use: "export", Short: "Write a run's results from storage", Args: outputArgs,
		Long: "Write a run's results from storage." + filterHelp,
		Example: `  orca results export --format json --output-dir ./exports
  orca results export --run RUN_ID --format txt,csv --parameterized --output-dir ./parameters
  orca results export --run RUN_ID --report --output-dir ./report`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts, err := of.options(a.cfg)
			if err != nil {
				return err
			}
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				opts.Filter, opts.Scorer, opts.Force = in.Filter, in.Scorer, force
				dir, totals, err := export.WriteReport(ctx, in.Store, in.Job, opts)
				if err != nil {
					return err
				}
				files, leads := export.ReportFiles(dir, opts.Report), &totals.Leads
				if len(files) == 0 {
					leads = nil
				}
				if a.json {
					return a.printJSON(struct {
						Run    string         `json:"run"`
						Output string         `json:"output"`
						Report []string       `json:"report,omitempty"`
						Leads  *report.Counts `json:"leads,omitempty"`
						Detail int            `json:"internal_details,omitempty"`
					}{in.Job.ID, dir, files, leads, totals.Internal})
				}
				printLeads(a.err, files, leads, totals.Internal) // standard output stays the directory alone
				_, err = fmt.Fprintln(a.out, dir)
				return err
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	of.register(cmd, false)
	cmd.Flags().BoolVar(&force, "force", false, "replace an earlier export of the same run")
	return cmd
}

func (a *app) treeCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	cmd := &cobra.Command{
		Use: "tree", Short: "Print a run's URL path tree", Args: cobra.NoArgs, Long: "Print a run's URL path tree." + filterHelp,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				return export.Tree(ctx, in, a.json, a.out)
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	return cmd
}

func (a *app) urlsCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var secrets, endpoints bool
	cmd := &cobra.Command{
		Use: "urls", Short: "Print a run's URLs, for other tools or for searching", Args: cobra.NoArgs,
		Long: "Print a run's URLs, one per line, or as JSON Lines with --json." + filterHelp,
		Example: `  orca results urls --status 401,403
  orca results urls --group admin,api --min-score 30
  orca results urls --match '\.php\?' --program example-program
  orca results urls --param redirect_uri --include-secrets`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				return export.URLs(ctx, in, export.URLOptions{Endpoints: endpoints, JSON: a.json, IncludeSecrets: secrets}, a.out)
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	cmd.Flags().BoolVar(&endpoints, "endpoints", false, "print each address once, without its query")
	cmd.Flags().BoolVar(&secrets, "include-secrets", false, "print credentials and sensitive parameter values in plain text")
	return cmd
}

func (a *app) topCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var limit int
	cmd := &cobra.Command{
		Use: "top", Short: "Print the endpoints to look at first, with the reasons", Args: cobra.NoArgs,
		Long: `Print the endpoints to look at first, with the reasons.

A score adds up what ORCA knows about an endpoint: the patterns it matches, its
group and parameters, what it answered, what code says about it, and whether an
earlier run saw it. It says where to start, not what is vulnerable. The section
"scoring" of the configuration changes the weights and adds your own rules.` + filterHelp,
		Example: `  orca results top
  orca results top --new --limit 50
  orca results top --host api.example.com --tag only-in-code`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 1 {
				return usageError("--limit must be at least 1")
			}
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				top, err := export.Top(ctx, in, limit)
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(top)
				}
				if len(top) == 0 {
					fmt.Fprintln(a.err, "No endpoint of", in.Job.ID, "matches.")
					return nil
				}
				for _, e := range top {
					fmt.Fprintf(a.out, "%3d  %s\n", e.Score, e.Endpoint)
					if e.Title != "" {
						fmt.Fprintf(a.out, "     %q\n", e.Title)
					}
					for _, r := range e.Reasons {
						fmt.Fprintf(a.out, "     %+d %s\n", r.Points, r.Why)
					}
				}
				return nil
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum number of endpoints")
	return cmd
}

func (a *app) routesCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var match, source string
	var secrets bool
	cmd := &cobra.Command{
		Use: "routes", Short: "Print the endpoints that code, forms and API descriptions name", Args: cobra.NoArgs,
		Long: `Print the endpoints that scripts, source maps, forms and API descriptions
name, with their method and parameters. ORCA read them and did not send these
requests. A name in braces stands for a part that is only known while the code
runs.

Without --run, it uses the latest run.`,
		Example: `  orca results routes
  orca results routes --source source-map
  orca results routes --match '^(POST|PUT|DELETE) '`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			re, err := matcher(match)
			if err != nil {
				return err
			}
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				routes, err := export.Routes(ctx, in, secrets)
				if err != nil {
					return err
				}
				routes = slices.DeleteFunc(routes, func(r model.Route) bool {
					return source != "" && r.Source != source || re != nil && !re.MatchString(strings.TrimSpace(r.Method+" "+r.Target))
				})
				if a.json {
					return a.printJSON(append([]model.Route{}, routes...))
				}
				return a.table("METHOD\tADDRESS\tPARAMETERS\tSOURCE\tNAMED IN", func(w io.Writer) {
					for _, r := range routes {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Method, r.Target, strings.Join(r.Params, " "), r.Source, strings.TrimSpace(fmt.Sprintf("%s %s:%d", r.Page, r.File, r.Line)))
					}
				})
			})
		},
	}
	rf.register(cmd)
	f := cmd.Flags()
	f.StringVar(&ff.f.Domain, "domain", "", "only this registered domain")
	f.StringVar(&ff.f.Host, "host", "", "only this hostname, of the page or of the endpoint")
	f.StringVar(&match, "match", "", "only those whose method and address match this regular expression, in any case")
	f.StringVar(&source, "source", "", "only from: javascript, source-map, form, api-description or graphql")
	f.BoolVar(&secrets, "include-secrets", false, "print credentials and sensitive parameter values in plain text")
	return cmd
}

func (a *app) assetsCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var src string
	var all, names bool
	cmd := &cobra.Command{
		Use: "assets", Short: "Print the hosts, addresses and ports that external sources know", Args: cobra.NoArgs,
		Long: `Print the hosts, addresses and ports that external sources know. ORCA did not
check them, so a host may be gone and a port may be closed.

With --names, it prints every hostname in scope that the run knows of, also from
the crawlers, one per line.

Without --run, it uses the latest run.`,
		Example: `  orca results assets
  orca results assets --source shodan
  orca results assets --names`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if names && (all || src != "") {
				return usageError("use --names without --all and --source")
			}
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				if names {
					list, err := export.Names(ctx, in.Store, in.Job, in.Filter.Filter)
					if err != nil {
						return err
					}
					if a.json {
						return a.printJSON(append([]string{}, list...))
					}
					for _, n := range list {
						fmt.Fprintln(a.out, n)
					}
					return nil
				}
				list := []model.Asset{}
				err := in.Store.EachAsset(ctx, in.Job.Seq, in.Filter.Filter, func(x model.Asset) error {
					if (all || x.InScope) && (src == "" || slices.Contains(x.Sources, src)) {
						list = append(list, x)
					}
					return nil
				})
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(list)
				}
				return a.table("HOST\tADDRESS\tPORT\tDETAIL\tSOURCES\tSCOPE", func(w io.Writer) {
					for _, x := range list {
						port, scope := "", "in"
						if x.Port > 0 {
							port = strconv.Itoa(x.Port)
						}
						if !x.InScope {
							scope = "out: " + x.Reason
						}
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Host, x.Address, port, x.Detail, strings.Join(x.Sources, " "), scope)
					}
				})
			})
		},
	}
	rf.register(cmd)
	f := cmd.Flags()
	f.StringVar(&ff.f.Domain, "domain", "", "only this registered domain")
	f.StringVar(&ff.f.Host, "host", "", "only this hostname")
	f.StringVar(&src, "source", "", "only what this source knows, such as shodan")
	f.BoolVar(&all, "all", false, "also hosts that are not in scope")
	f.BoolVar(&names, "names", false, "print only the names of all hosts in scope, one per line")
	return cmd
}

func (a *app) wordlistCmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	var kind string
	cmd := &cobra.Command{
		Use: "wordlist", Short: "Print a wordlist made of the target's own names", Args: cobra.NoArgs,
		Long: `Print a wordlist made of the target's own names, the most frequent first. It
comes from the URLs of the run and from what code names. ORCA does no brute
forcing itself; check the rules of the program before you use the list.

  --kind words    folders and files, without numbers and other IDs
  --kind paths    whole paths
  --kind params   names of parameters` + filterHelp,
		Example: `  orca results wordlist --kind params --host api.example.com > params.txt`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !slices.Contains(export.WordKinds, kind) {
				return usageError("--kind must be one of %s, got %q", strings.Join(export.WordKinds, ", "), kind)
			}
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				words, err := export.Wordlist(ctx, in, kind)
				if err != nil {
					return err
				}
				if a.json {
					return a.printJSON(append([]string{}, words...))
				}
				for _, w := range words {
					if _, err := fmt.Fprintln(a.out, w); err != nil {
						return err
					}
				}
				return nil
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	cmd.Flags().StringVar(&kind, "kind", "words", "words, paths or params")
	return cmd
}

func (a *app) openAPICmd() *cobra.Command {
	var rf runFlags
	var ff filterFlags
	cmd := &cobra.Command{
		Use: "openapi", Short: "Print an OpenAPI description of what was found on one host", Args: cobra.NoArgs,
		Long: `Print an OpenAPI 3 description of what was found on one host, to load into an
intercepting proxy or an API client. Numbers and other IDs in paths become
variables. The methods and fields come from the crawl and from code. It
describes what ORCA has seen, so it is neither complete nor confirmed.` + filterHelp,
		Example: `  orca results openapi --host api.example.com > api.json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.read(cmd, &rf, &ff, func(ctx context.Context, in *intel.Reader) error {
				doc, err := export.OpenAPI(ctx, in)
				var many *export.ManyHostsError
				if errors.As(err, &many) {
					return usageError("the run has several hosts; choose one with --host: %s", strings.Join(many.Hosts, ", "))
				}
				if err != nil {
					return err
				}
				return a.printJSON(doc)
			})
		},
	}
	rf.register(cmd)
	ff.register(cmd)
	return cmd
}
