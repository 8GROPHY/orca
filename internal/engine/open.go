package engine

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/urlx"
)

// maxSourceMaps is how many source maps a run opens.
const maxSourceMaps = 300

// maxSilence is how many requests in a row may go unanswered before ORCA
// leaves a host alone.
const maxSilence = 5

// open requests pages of one host through the gate, for one of ORCA's own
// tasks.
func (x *execution) open(ctx context.Context, t model.Task, s *sink) (res adapter.Result, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(x.profile.Timeout))
	defer cancel()
	// The content is read like that of the pages that a crawler opens.
	hooks := s.hooks()
	fetch := func(ctx context.Context, u string) error { return x.gate.Fetch(ctx, u, hooks) }
	if t.Purpose == model.PurposeGuess {
		if fetch, err = x.guesser(ctx, s); err != nil {
			return res, err
		}
	}
	urls := t.URLs
	queue := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	silence, stopped := 0, false
	for range min(x.profile.Concurrency, max(1, int(x.profile.RatePerHost)), len(urls)) {
		wg.Go(func() {
			for u := range queue {
				err := fetch(ctx, u)
				var blocked *proxy.BlockedError
				mu.Lock()
				res.Lines++
				switch {
				case err == nil:
					res.Findings++
					silence = 0
				case errors.As(err, &blocked):
				default:
					silence++
					stopped = stopped || silence >= maxSilence
				}
				mu.Unlock()
			}
		})
	}
	for _, u := range urls {
		mu.Lock()
		stop := stopped
		mu.Unlock()
		if stop || ctx.Err() != nil {
			break
		}
		queue <- u
	}
	close(queue)
	wg.Wait()
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if stopped && res.Findings > 0 {
		res.Warnings = []string{"the host stopped answering"}
	}
	return res, nil
}

// openSourceMaps schedules the source maps that scripts name.
func (x *execution) openSourceMaps(ctx context.Context) (bool, error) {
	if !x.profile.JavaScript || !x.contactsTargets() {
		return false, nil
	}
	maps, err := x.Store.UnopenedURLs(ctx, x.job.Seq, fromMapComment)
	if err != nil {
		return false, err
	}
	return x.addOwnTasks(ctx, maps, model.PurposeSourceMap, maxSourceMaps)
}

// probeEndpoints schedules one request to each endpoint that was found and
// never opened, the most promising first.
func (x *execution) probeEndpoints(ctx context.Context) (bool, error) {
	if x.profile.ProbeURLs == 0 {
		return false, nil
	}
	urls, err := x.Store.UnopenedURLs(ctx, x.job.Seq, "")
	if err != nil {
		return false, err
	}
	rank := map[string]analyze.Priority{}
	urls = slices.DeleteFunc(urls, func(raw string) bool {
		u, err := urlx.Parse(raw)
		if err != nil || !harmless(u) {
			return true
		}
		_, hits := analyze.Path(u, urlx.RegisteredDomain(u.Host))
		for _, h := range hits {
			rank[raw] = max(rank[raw], h.Rule.Priority)
		}
		return false
	})
	slices.SortStableFunc(urls, func(a, b string) int { return cmp.Compare(rank[b], rank[a]) })
	return x.addOwnTasks(ctx, urls, model.PurposeProbe, x.profile.ProbeURLs)
}

// change is a word in a path that suggests that opening it does something.
var change = regexp.MustCompile(`(?i)(^|[/._-])(log-?out|sign-?out|log-?off|delete|remove|destroy|unsubscribe|disable|enable|deactivate|activate|` +
	`cancel|revoke|reset|purge|flush|clear|erase|wipe|shutdown|restart|reboot|start|stop|install|uninstall|drop|terminate|kill|confirm|approve|` +
	`reject|accept|decline|verify|save|add|create|update|submit|send|resend|pay|refund|transfer|publish|lock|unlock|block|unblock|ban|execute|trigger)([/._?-]|$)`)

// camel is where a new word starts in a name such as deleteUser.
var camel = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func changes(s string) bool { return change.MatchString(camel.ReplaceAllString(s, "$1-$2")) }

// harmless reports whether a URL that nobody linked to may be opened. It
// leaves out static files, paths and parameters that suggest a change, and
// links with a credential, which often work only once.
func harmless(u urlx.URL) bool {
	if u.Scheme != "http" && u.Scheme != "https" || staticExtensions[u.Extension()] || changes(u.Path) || urlx.Redact(u.Normalized) != u.Normalized {
		return false
	}
	for pair := range strings.SplitSeq(u.Query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if changes(name) || changes(value) {
			return false
		}
	}
	return true
}

// addOwnTasks schedules tasks for ORCA itself, up to a number of URLs per run.
func (x *execution) addOwnTasks(ctx context.Context, urls []string, purpose string, limit int) (bool, error) {
	used, err := x.Store.CountFollowed(ctx, x.job.Seq, purpose)
	if err != nil {
		return false, err
	}
	byHost := map[string][]string{}
	var hosts []string
	for _, raw := range urls {
		u, err := urlx.Parse(raw)
		if err != nil || used >= limit || !x.gate.Check(u).Allowed {
			continue
		}
		if byHost[u.Host] == nil {
			hosts = append(hosts, u.Host)
		}
		byHost[u.Host] = append(byHost[u.Host], raw)
		used++
	}
	var tasks []model.Task
	for _, h := range hosts {
		for group := range slices.Chunk(byHost[h], maxURLsPerTask) {
			tasks = append(tasks, model.Task{Tool: adapter.Builtin, Seed: group[0], URLs: group, Purpose: purpose})
		}
	}
	if len(tasks) == 0 {
		return false, nil
	}
	x.Log.Info("opening pages without a crawler", "purpose", purpose, "tasks", len(tasks))
	return true, x.Store.AddTasks(ctx, x.job.Seq, nil, tasks)
}

// contactsTargets reports whether one of the selected tools does.
func (x *execution) contactsTargets() bool {
	return slices.ContainsFunc(x.tools, func(a adapter.Adapter) bool { return a.Mode() == adapter.Active })
}
