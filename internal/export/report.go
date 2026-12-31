package export

import (
	"path/filepath"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
)

func (w *writer) writeReport(m manifest, st model.JobStats, job model.Job, hosts []Host) (err error) {
	run := report.Run{Program: job.Program, ID: job.ID, State: job.State, Complete: m.Complete, Note: m.Note, Profile: job.Profile,
		Started: job.StartedAt, Finished: job.FinishedAt, HostStatus: map[string]string{}, Requests: st.Requests}
	for _, t := range m.Tools {
		run.Tools = append(run.Tools, strings.TrimSpace(t.Tool+" "+t.Versions))
	}
	for _, h := range hosts {
		run.HostStatus[h.Host] = h.Status
	}
	run.Filter = w.o.Filter.Describe()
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
