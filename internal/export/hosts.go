package export

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
)

// What became of a target host.
const (
	HostCrawled    = "crawled"
	HostArchives   = "archives_only" // only archives and other sources were asked
	HostUnfinished = "unfinished"
	HostFailed     = "failed"
	HostNoAnswer   = "no_answer"
	HostNoAddress  = "no_address"
	HostSkipped    = "skipped" // refused by scope, or no tool can process it
)

// HostStatuses lists every status in the order reports show them.
var HostStatuses = []string{HostCrawled, HostArchives, HostUnfinished, HostFailed, HostNoAnswer, HostNoAddress, HostSkipped}

// Host is the outcome of a run for one host. Archives may know URLs of a host
// that does not answer, so any status can come with URLs.
type Host struct {
	Host       string `json:"host"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	URLs       int64  `json:"urls"`
	Discovered bool   `json:"discovered,omitempty"` // found by the run, not part of the input
}

var hostColumns = []string{"host", "status", "urls", "detail", "discovered"}

func (h Host) cells() []string {
	return []string{h.Host, h.Status, strconv.FormatInt(h.URLs, 10), h.Detail, strconv.FormatBool(h.Discovered)}
}

// line is tab-separated, starting with the host, so the file can also be used
// as an input list.
func (h Host) line() string {
	detail := strings.Join(strings.Fields(h.Detail), " ")
	return strings.TrimSpace(fmt.Sprintf("%s\t%s\t%d\t%s", h.Host, h.Status, h.URLs, detail))
}

// Hosts reports the outcome of every host a run was pointed at or scheduled
// itself, ordered by name.
func Hosts(ctx context.Context, s store.Store, job model.Job) ([]Host, error) {
	targets, err := s.Targets(ctx, job.Seq)
	if err != nil {
		return nil, err
	}
	tasks, err := s.Tasks(ctx, job.Seq)
	if err != nil {
		return nil, err
	}
	urls, err := s.URLsByHost(ctx, job.Seq)
	if err != nil {
		return nil, err
	}
	byHost := map[string][]model.Task{}
	questions := map[string]model.Task{} // to external sources, which can be about a domain above the host
	for _, t := range tasks {
		if t.Tool == adapter.OSINT {
			questions[t.Seed] = t
		}
		byHost[t.Host()] = append(byHost[t.Host()], t)
	}
	hosts := map[string]Host{}
	for _, t := range targets {
		if t.Host == "" {
			continue // not a host at all; the manifest has the reason
		}
		if !t.Accepted {
			if _, ok := hosts[t.Host]; !ok {
				hosts[t.Host] = Host{Host: t.Host, Status: HostSkipped, Detail: t.Reason, URLs: urls[t.Host]}
			}
			continue
		}
		h := Host{Host: t.Host, URLs: urls[t.Host], Discovered: t.Kind == target.KindDiscovered}
		own := slices.Clone(byHost[t.Host])
		for domain := t.Host; domain != ""; {
			_, domain, _ = strings.Cut(domain, ".")
			if x, ok := questions[domain]; ok {
				own = append(own, x)
			}
		}
		h.Status, h.Detail = hostStatus(own)
		hosts[t.Host] = h
	}
	out := make([]Host, 0, len(hosts))
	for _, name := range slices.Sorted(maps.Keys(hosts)) {
		out = append(out, hosts[name])
	}
	return out, nil
}

// hostStatus derives a host's status from its tasks. Passive tools count only
// when no crawler was planned, because an archive says nothing about the host.
// The pages that ORCA opened itself count only then, too: they are extras.
func hostStatus(tasks []model.Task) (status, detail string) {
	var active, own, passive []model.Task
	for _, t := range tasks {
		switch a, err := adapter.Get(t.Tool); {
		case t.Tool == adapter.Builtin:
			own = append(own, t)
		case err == nil && a.Mode() == adapter.Passive:
			passive = append(passive, t)
		default:
			active = append(active, t)
		}
	}
	done := HostCrawled
	if len(active) == 0 {
		active = own
	}
	if len(active) == 0 {
		active, done = passive, HostArchives
	}
	if len(active) == 0 {
		return HostSkipped, "no selected tool could work on this target"
	}
	found := map[string]bool{}
	for _, t := range active {
		st := HostUnfinished
		switch {
		case t.State == model.TaskCompleted:
			st = done
		case t.State == model.TaskSkipped:
			st = HostNoAddress
		case t.State == model.TaskFailed && t.Stats.NoAnswer:
			st = HostNoAnswer
		case t.State == model.TaskFailed:
			st = HostFailed
		}
		found[st] = true
		if detail == "" && t.Error != "" {
			detail = t.Error
		} else if detail == "" && t.Stats.TimedOut {
			detail = t.Tool + " reached its time limit"
		}
	}
	for _, st := range []string{HostUnfinished, done, HostFailed, HostNoAnswer, HostNoAddress} {
		if found[st] {
			return st, detail
		}
	}
	return HostUnfinished, detail
}
