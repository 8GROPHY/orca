package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/source"
	"github.com/8GROPHY/orca/internal/urlx"
)

// domains returns what to ask external sources about: for all hosts with the
// same registered domain, the lowest domain that they have in common. One
// question per domain instead of one per host spares the quota of the sources.
func domains(hosts []string) []string {
	common := map[string]string{}
	for _, h := range hosts {
		apex := urlx.RegisteredDomain(h)
		d, ok := common[apex]
		if !ok {
			common[apex] = h
			continue
		}
		for !under(h, d) {
			_, d, _ = strings.Cut(d, ".") // ends at the registered domain at the latest
		}
		common[apex] = d
	}
	return slices.Sorted(maps.Values(common))
}

// under reports whether host is the domain or one of its subdomains.
func under(host, domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }

// ask passes a question on to the external sources.
func (r ToolRunner) ask(ctx context.Context, a adapter.Adapter, spec adapter.Spec, emit func(adapter.Finding) error) (adapter.Result, error) {
	var res adapter.Result
	if err := a.Validate(spec); err != nil {
		return res, adapter.Permanent(err)
	}
	if r.Sources == nil {
		return res, adapter.Permanent(errors.New("the external sources are not set up"))
	}
	stats, err := r.Sources.Ask(ctx, source.Question{Domain: spec.Seed, Subdomains: spec.Subdomains, Names: spec.Sources, Tools: spec.Tools,
		Timeout: spec.Timeout, InScope: spec.InScope}, func(f source.Finding) error {
		res.Findings++
		return emit(adapter.Finding{URL: f.URL, Source: f.Source, Parent: f.Parent, Asset: f.Asset})
	})
	res.Lines, res.Sources, res.Warnings = res.Findings, stats, source.Problems(stats)
	if err == nil && len(stats) == 0 {
		err = adapter.Permanent(errors.New("none of the chosen sources can be asked; see: orca sources list"))
	}
	return res, err
}

// question completes the spec of an osint task. Its seed can be a domain that
// is not a target, so the targets below it decide whether it may be asked.
func (x *execution) question(ctx context.Context, t model.Task, spec *adapter.Spec) error {
	targets, err := x.Store.Targets(ctx, x.job.Seq)
	if err != nil {
		return err
	}
	allowed := false
	for _, tg := range targets {
		if tg.Accepted && under(tg.Host, t.Seed) && x.checkHost(tg.Host).Allowed {
			allowed = true
			spec.Subdomains = spec.Subdomains || tg.Host != t.Seed
		}
	}
	if !allowed {
		return adapter.Permanent(fmt.Errorf("no target of %s is in scope anymore", t.Seed))
	}
	below := true
	for _, p := range x.policies {
		below = below && p.Below(t.Seed)
	}
	spec.Subdomains = spec.Subdomains || below
	spec.Sources = x.profile.Sources
	for _, a := range x.tools {
		spec.Tools = append(spec.Tools, a.Name())
	}
	spec.InScope = func(host string) bool { return x.checkHost(host).Allowed }
	return nil
}

// Limits of looking up names before they become targets.
const (
	lookupsAtOnce = 32
	lookupTimeout = 5 * time.Second
)

// existing returns the first n of the hosts that have an address. External
// sources remember names that are long gone, and each of them would use up one
// of the few hosts that a run may add.
func (x *execution) existing(ctx context.Context, hosts []string, n int) ([]string, error) {
	var out []string
	most := 20*n + 100 // names to look up
	for part := range slices.Chunk(hosts[:min(len(hosts), most)], lookupsAtOnce) {
		if len(out) >= n || ctx.Err() != nil {
			break
		}
		found := make([]bool, len(part))
		var wg sync.WaitGroup
		for i, h := range part {
			wg.Go(func() {
				lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
				defer cancel()
				found[i] = x.gate.Resolves(lctx, h)
			})
		}
		wg.Wait()
		for i, h := range part {
			if found[i] {
				out = append(out, h)
			} else if ctx.Err() == nil {
				x.nameless[h] = true
			}
		}
	}
	return out[:min(len(out), n)], ctx.Err()
}
