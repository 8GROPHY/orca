package export

import (
	"cmp"
	"context"
	"path/filepath"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/store"
)

func (w *writer) startReport(ctx context.Context, s store.Store, job model.Job) (err error) {
	if w.matches, err = s.ContentMatches(ctx, job.Seq, w.o.Filter); err != nil {
		return err
	}
	w.report, err = report.NewCollector(w.root, w.spool, w.o.Report, w.o.IncludeSecrets)
	return err
}

// analyze passes a URL to the report, together with what was found in its
// content. Both lists have the same order.
func (w *writer) analyze(r model.URLRecord) error {
	if w.report == nil {
		return nil
	}
	if err := w.analyzeRest(&r); err != nil {
		return err
	}
	var found []model.ContentMatch
	if len(w.matches) > 0 && w.matches[0].URL.Normalized == r.URL.Normalized {
		found = w.matches[0].Matches
		w.matches = w.matches[1:]
	}
	return w.report.Add(r, found)
}

// analyzeRest reports pages with matches that come before a URL, or all of
// them. The run did not list these pages: a crawler opened them without
// mentioning it, or the filter leaves them out.
func (w *writer) analyzeRest(before *model.URLRecord) error {
	f := w.o.Filter
	listed := f.Tool == "" && !f.JavaScript && !f.Params
	for len(w.matches) > 0 {
		p := w.matches[0]
		if before != nil && order(p, *before) >= 0 {
			return nil
		}
		w.matches = w.matches[1:]
		if !listed {
			continue
		}
		if err := w.report.Add(model.URLRecord{URL: p.URL, RegisteredDomain: p.RegisteredDomain, Observed: p.Observed}, p.Matches); err != nil {
			return err
		}
	}
	return nil
}

// order compares a page with a URL in the way the store sorts them.
func order(p model.PageMatches, r model.URLRecord) int {
	return cmp.Or(strings.Compare(p.RegisteredDomain, r.RegisteredDomain), strings.Compare(p.URL.Host, r.URL.Host),
		strings.Compare(p.URL.Origin()+p.URL.Path, r.URL.Origin()+r.URL.Path), strings.Compare(p.URL.Normalized, r.URL.Normalized))
}

func (w *writer) writeReport(m manifest, st model.JobStats, job model.Job, hosts []Host) (err error) {
	run := report.Run{Program: job.Program, ID: job.ID, State: job.State, Complete: m.Complete, Note: m.Note, Profile: job.Profile,
		Started: job.StartedAt, Finished: job.FinishedAt, HostStatus: map[string]string{}, Requests: st.Requests}
	for _, t := range m.Tools {
		run.Tools = append(run.Tools, strings.TrimSpace(t.Tool+" "+t.Versions))
	}
	for _, h := range hosts {
		run.HostStatus[h.Host] = h.Status
	}
	f := w.o.Filter
	for _, part := range []struct {
		on   bool
		text string
	}{{f.Domain != "", "the domain " + f.Domain}, {f.Host != "", "the host " + f.Host}, {f.Tool != "", "URLs that " + f.Tool + " found"},
		{f.JavaScript, "JavaScript files"}, {f.Params, "URLs with parameters"}} {
		if part.on {
			run.Filter = append(run.Filter, part.text)
		}
	}
	w.totals, err = w.report.Write(w.root, run)
	return err
}

// ReportFiles returns the paths of the report below a results directory.
func ReportFiles(dir string, formats []string) []string {
	var out []string
	for _, f := range formats {
		out = append(out, filepath.Join(dir, "report."+f))
	}
	return out
}
