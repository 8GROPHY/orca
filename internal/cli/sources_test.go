package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
)

// library adds an external source to the configuration that needs a key. All
// that ORCA knows are turned off, so that no test contacts one.
func library(t *testing.T, base []string) *atomic.Int64 {
	t.Helper()
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Header.Get("X-Key") != "correct-key" {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error": "the key `+r.Header.Get("X-Key")+` is wrong"}`)
			return
		}
		io.WriteString(w, `["https://api.`+r.URL.Query().Get("q")+`/v1/users?id=1", "www.example.com"]`)
	}))
	t.Cleanup(srv.Close)
	f, err := os.OpenFile(base[1], os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(`sources:
  disabled: [archives, threat-intelligence, search, certificates, dns, scanners]
  custom:
    - {name: library, url: "` + srv.URL + `/?q={domain}", headers: {X-Key: "${LIBRARY_KEY}"}}
    - {name: shelf, url: "` + srv.URL + `/?q={domain}", headers: {X-Key: "correct-key"}}
`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir() // no keys of the person who runs the tests
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	t.Setenv("LIBRARY_KEY", "")
	t.Setenv("ORCA_KEYS_FILE", "")
	return &asked
}

func TestSourcesOfARun(t *testing.T) {
	base := setup(t)
	asked := library(t, base)
	run := func(want int, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(base[:2:2], args...)...)
		if code != want {
			t.Fatalf("orca %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		if strings.Contains(out+errOut, "correct-key") {
			t.Errorf("orca %v prints the key:\n%s%s", args, out, errOut)
		}
		return out, errOut
	}
	recon := []string{"recon", "--target", "example.com", "--profile", "once", "--tools", "osint"}
	with := func(args ...string) []string { return append(recon[:len(recon):len(recon)], args...) }

	// A source that was named has to work, one that was not may lack its key.
	if _, msg := run(exitUsage, with("--sources", "library")...); !strings.Contains(msg, "the source library needs LIBRARY_KEY") {
		t.Errorf("message %q", msg)
	}
	if _, msg := run(exitUsage, with("--sources", "nope")...); !strings.Contains(msg, `unknown source "nope"`) {
		t.Errorf("message %q", msg)
	}
	run(exitUsage, with("--exclude-sources", "shelf")...)
	run(exitUsage, "recon", "--target", "example.com", "--tools", "urlfinder", "--exclude-sources", "shelf")
	if asked.Load() != 0 {
		t.Error("a mistake in the command caused a request")
	}
	out, msg := run(0, with("--include-subdomains")...)
	if !strings.Contains(out, "Sources       1 asked, 1 knew something, 0 failed") || !strings.Contains(out, "Known hosts   2 in scope, 0 out of scope") ||
		!strings.Contains(msg, "Asking 1 of 2 external sources. More answer with a key") {
		t.Errorf("output\n%s%s", out, msg)
	}

	if err := os.WriteFile(".env", []byte("LIBRARY_KEY='correct-key'\nOTHER=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var rep runReport
	// The sources join the tools that were chosen.
	out, _ = run(0, "--json", "recon", "--target", "example.com", "--profile", "once", "--tools", "urlfinder", "--sources", "library,shelf", "--format", "txt")
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Sources) != 2 || rep.Stats.UniqueURLs != 2 || rep.Stats.URLsByTool["osint"] != 1 || rep.Stats.URLsByTool["urlfinder"] != 1 {
		t.Fatalf("report %+v, %v", rep, err)
	}
	for _, name := range []string{"assets.txt", "subdomains.txt"} {
		if _, err := os.Stat(filepath.Join(rep.Output, name)); err != nil {
			t.Error(err)
		}
	}
	for args, want := range map[string]string{
		"results assets --names":              "api.example.com\nexample.com\nwww.example.com\n",
		"results assets --names --host nope":  "",
		"results assets":                      "library shelf",
		"results assets --source library":     "www.example.com",
		"results urls --tool osint":           "https://api.example.com/v1/users?id=1\n",
		"jobs status " + rep.Run:              "shelf    answered",
		"--json results assets":               `"in_scope": true`,
		"--json results assets --source nope": "[]",
	} {
		out, _ := run(0, strings.Fields(args)...)
		if !strings.Contains(out, want) || want == "" && out != "" {
			t.Errorf("orca %s:\n%s", args, out)
		}
	}
	run(exitUsage, "results", "assets", "--names", "--source", "library")

	// What was left out stays out when the run is repeated.
	out, _ = run(0, append([]string{"--json"}, with("--exclude-sources", "library")...)...)
	if rep = (runReport{}); json.Unmarshal([]byte(out), &rep) != nil || len(rep.Sources) != 1 || rep.Sources[0].Name != "shelf" {
		t.Errorf("report %+v", rep)
	}
}

func TestSourcesCommand(t *testing.T) {
	base := setup(t)
	asked := library(t, base)
	sources := func(want int, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(append(base[:2:2], "sources"), args...)...)
		if code != want {
			t.Fatalf("orca sources %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		if strings.Contains(out+errOut, "-key") {
			t.Errorf("orca sources %v prints a key:\n%s%s", args, out, errOut)
		}
		return out, errOut
	}
	out, _ := sources(0, "list")
	if !strings.Contains(out, "1 of 2 sources are ready") || !strings.Contains(out, "needs a key  LIBRARY_KEY ") {
		t.Errorf("list:\n%s", out)
	}
	if out, _ = sources(0, "check", "--domain", "example.com"); strings.Count(out, "\n") != 2 || !strings.Contains(out, "shelf   answered  1     2") {
		t.Errorf("check:\n%s", out)
	}
	sources(exitUsage, "check", "library")
	sources(exitUsage, "check", "--domain", "db.corp.internal")

	// A wrong key is named as the reason, and never repeated.
	keys := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(keys, []byte("LIBRARY_KEY=wrong-key\nLIBARY_KEY=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ORCA_KEYS_FILE", keys)
	before := asked.Load()
	if out, msg := sources(exitFailure, "check", "library", "--domain", "example.org"); !strings.Contains(out, "library  failed") || !strings.Contains(msg, "LIBARY_KEY") {
		t.Errorf("check:\n%s%s", out, msg)
	}
	if n := asked.Load() - before; n != 1 {
		t.Errorf("a wrong key was tried %d times", n)
	}
	out, _ = orca2(t, base, "--json", "sources", "check", "shelf", "--domain", "example.com")
	var stats []model.SourceStats
	if err := json.Unmarshal([]byte(out), &stats); err != nil || len(stats) != 1 || stats[0].Hosts != 2 {
		t.Errorf("check: %s %v", out, err)
	}
	if out, _ = sources(0, "list", "--missing"); !strings.Contains(out, "1 of") && !strings.Contains(out, "2 of 2") {
		t.Errorf("list:\n%s", out)
	}
	if out, _ = sources(0, "template"); !slices.Contains(strings.Split(out, "\n"), "LIBRARY_KEY=") {
		t.Errorf("template:\n%s", out)
	}
	t.Setenv("ORCA_KEYS_FILE", keys+"-missing")
	if _, msg := sources(exitUsage, "list"); !strings.Contains(msg, "-missing") {
		t.Errorf("message %q", msg)
	}
}

func orca2(t *testing.T, base []string, args ...string) (string, string) {
	t.Helper()
	_, out, errOut := orca(t, "", append(base[:2:2], args...)...)
	return out, errOut
}
