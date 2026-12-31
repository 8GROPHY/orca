package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMonitor(t *testing.T) {
	base := setup(t)
	conf := base[1]
	var sent []string
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		sent = append(sent, string(b))
	}))
	defer hook.Close()
	f, err := os.OpenFile(conf, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("notify: {url: \"" + hook.URL + "/secret\"}\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	run := func(want int, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(base[:2:2], args...)...)
		if code != want {
			t.Fatalf("orca %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		return out, errOut
	}
	messages := func(want int) string {
		t.Helper()
		if len(sent) != want {
			t.Fatalf("%d messages, want %d: %q", len(sent), want, sent)
		}
		return strings.Join(sent[max(0, want-1):], "")
	}
	mark := func(name string) string {
		t.Helper()
		path := filepath.Join(filepath.Dir(conf), name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	run(0, "monitor", "--test-notification")
	messages(1)
	run(exitFailure, "monitor", "--once", "--program", "example.com")
	run(0, "program", "create", "example.com")
	if _, msg := run(exitUsage, "monitor", "--once", "--program", "example.com"); !strings.Contains(msg, "has no run to repeat") {
		t.Errorf("no advice in %q", msg)
	}
	run(0, "recon", "--target", "example.com", "--program", "example.com", "--add-to-scope", "--tools", "urlfinder", "--profile", "once", "--format", "json", "--tree")

	// Nothing changes, so nothing is sent.
	out, _ := run(0, "monitor", "--once", "--program", "example.com")
	if !strings.Contains(out, "No difference.") || strings.Contains(out, "Note:") {
		t.Errorf("monitor printed\n%s", out)
	}
	messages(1)

	more := mark("more")
	out, _ = run(0, "--json", "monitor", "--once", "--program", "example.com")
	var c cycle
	if err := json.Unmarshal([]byte(out), &c); err != nil || strings.Count(out, "\n") != 1 {
		t.Fatalf("%v in %s", err, out)
	}
	if c.Changes == nil || c.Changes.Totals.Never != 1 || c.Changes.New[0].Endpoint.Endpoint != "https://example.com/backup.sql" || strings.Contains(out, "c2VjcmV0") {
		t.Errorf("changes %+v", c.Changes)
	}
	if got := extensions(t, c.Report.Output); got != ".json" {
		t.Errorf("the repeated run wrote %s", got)
	}
	if m := messages(2); !strings.Contains(m, "https://example.com/backup.sql") || strings.Contains(m, "c2VjcmV0") {
		t.Errorf("message %s", m)
	}
	for args, want := range map[string]string{
		"diff":                    "https://example.com/backup.sql",
		"diff --list new":         "https://example.com/backup.sql\n",
		"--json diff":             `"never_seen_before": 1`,
		"diff --min-score 100":    "No difference",
		"urls --new":              "https://example.com/backup.sql?token=REDACTED\n",
		"diff --host example.org": "No difference",
	} {
		words := append([]string{"results"}, strings.Fields(args)...)
		if out, _ := run(0, words...); !strings.Contains(out, want) {
			t.Errorf("results %s:\n%s", args, out)
		}
	}

	// What disappears is printed, but is no reason for a message.
	if err := os.Remove(more); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(0, "monitor", "--once", "--program", "example.com"); !strings.Contains(out, "Not found again") {
		t.Errorf("monitor printed\n%s", out)
	}
	messages(2)

	fail := mark("fail")
	run(exitFailure, "monitor", "--once", "--program", "example.com")
	if m := messages(3); !strings.Contains(m, "the run of example.com failed") {
		t.Errorf("message %s", m)
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	// The failed run is repeated, but not compared with.
	if out, _ := run(0, "monitor", "--once", "--program", "example.com"); !strings.Contains(out, "No difference.") {
		t.Errorf("monitor printed\n%s", out)
	}

	// Old runs can go, and what they saw is still not new.
	mark("more")
	if out, msg := run(0, "monitor", "--once", "--program", "example.com", "--keep", "3"); !strings.Contains(out, "(0 never seen before)") || !strings.Contains(msg, "--keep") {
		t.Errorf("monitor printed\n%s%s", out, msg)
	}
	messages(3)
	if out, _ := run(0, "--json", "jobs", "list"); strings.Count(out, `"id"`) != 3 {
		t.Errorf("--keep 3 left\n%s", out)
	}

	// Deleting a run leaves its files alone.
	out, _ = run(0, "--json", "jobs", "list", "--limit", "1")
	var last []struct {
		ID     string
		Output struct{ Dir string }
	}
	if err := json.Unmarshal([]byte(out), &last); err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(last[0].Output.Dir, "example.com", last[0].ID)
	run(0, "jobs", "delete", last[0].ID)
	run(exitFailure, "jobs", "status", last[0].ID)
	if _, err := os.Stat(files); err != nil {
		t.Errorf("the exported files are gone: %v", err)
	}
	if out, _ := run(0, "audit"); !strings.Contains(out, "job_deleted") {
		t.Errorf("audit log:\n%s", out)
	}
}

func TestMonitorWaits(t *testing.T) {
	base := setup(t)
	if code, _, errOut := orca(t, "", append(base[:2:2], "recon", "--target", "example.com", "--tools", "urlfinder")...); code != 0 {
		t.Fatal(errOut)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var out strings.Builder
	errOut := &stopper{text: "Next run at ", stop: cancel}
	a := &app{out: &out, err: errOut}
	root := a.root()
	root.SetArgs(append(base[:2:2], "monitor", "--program", "example.com", "--every", "1h"))
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(errOut.String(), errOut.text) || out.Len() > 0 {
		t.Errorf("a run that is not due yet was started: %s%s", errOut, &out)
	}
}

// stopper calls stop once text was written.
type stopper struct {
	strings.Builder
	text string
	stop func()
}

func (s *stopper) Write(p []byte) (int, error) {
	defer func() {
		if strings.Contains(s.String(), s.text) {
			s.stop()
		}
	}()
	return s.Builder.Write(p)
}
