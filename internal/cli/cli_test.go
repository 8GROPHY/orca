package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/export"
)

func orca(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Main(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func setup(t *testing.T) []string {
	t.Helper()
	t.Setenv("ORCA_CONFIG", "")
	dir := t.TempDir()
	// A passive tool that needs no network. It fails while a file named "fail"
	// is beside it and finds one more URL while there is one named "more".
	tool, script := filepath.Join(dir, "urlfinder"), `#!/bin/sh
case "$1" in
-version) echo "Current Version: v0.0.3";;
-h) printf ' -list\n -jsonl\n -collect-sources\n -proxy\n -no-color\n -disable-update-check\n -max-time\n -timeout\n -field-scope\n';;
*) [ -e "$(dirname "$0")/fail" ] && exit 1
[ -e "$(dirname "$0")/more" ] && echo '{"url":"https://example.com/backup.sql?token=c2VjcmV0c2VjcmV0","sources":["waybackarchive"]}'
echo '{"url":"https://example.com/a?id=1","sources":["waybackarchive"]}'; echo '{"url":"https://out.test/","sources":["x"]}';;
esac
`
	if runtime.GOOS == "windows" {
		tool, script = tool+".bat", `@echo off
if "%1"=="-version" (echo Current Version: v0.0.3& exit /b 0)
if "%1"=="-h" (
for %%f in (list jsonl collect-sources proxy no-color disable-update-check max-time timeout field-scope) do echo  -%%f
exit /b 0
)
if exist "%~dp0fail" exit /b 1
if exist "%~dp0more" echo {"url":"https://example.com/backup.sql?token=c2VjcmV0c2VjcmV0","sources":["waybackarchive"]}
echo {"url":"https://example.com/a?id=1","sources":["waybackarchive"]}
echo {"url":"https://out.test/","sources":["x"]}
`
	}
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "orca.yaml")
	if err := os.WriteFile(conf, []byte("data_dir: "+dir+"/data\noutput: {dir: "+dir+"/results}\ntools: {urlfinder: {path: "+tool+"}}\nprofiles: {once: {retries: 0}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--config", conf}
}

func TestStandaloneWorkflow(t *testing.T) {
	base := setup(t)
	run := func(want int, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(base[:2:2], args...)...)
		if code != want {
			t.Fatalf("orca %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		return out, errOut
	}
	out, _ := run(0, "--json", "recon", "--target", "example.com", "--tools", "urlfinder", "--tree")
	var rep runReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.State != "completed" || rep.Stats.UniqueURLs != 1 || rep.Stats.OutOfScope != 1 {
		t.Errorf("report %+v", rep)
	}
	if b, err := os.ReadFile(filepath.Join(rep.Output, "example.com", "example.com", "by-tool", "urlfinder.txt")); err != nil || string(b) != "https://example.com/a?id=1\n" {
		t.Errorf("%q %v", b, err)
	}
	if out, _ := run(0, "scope", "list", "--program", "example.com"); !strings.Contains(out, "include  example.com") || strings.Contains(out, "*.") {
		t.Errorf("implicit scope is not minimal:\n%s", out)
	}
	run(exitScope, "scope", "check", "--program", "example.com", "https://sub.example.com/")
	run(0, "scope", "check", "--program", "example.com", "https://example.com/x")
	if out, _ := run(0, "jobs", "list"); !strings.Contains(out, rep.Run) {
		t.Errorf("jobs list:\n%s", out)
	}
	run(0, "jobs", "status", rep.Run)
	if out, _ := run(0, "audit"); !strings.Contains(out, "job_completed") || !strings.Contains(out, "scope_changed") {
		t.Errorf("audit log:\n%s", out)
	}
	if out, _ := run(0, "audit", "--run", rep.Run, "--limit", "1"); !strings.Contains(out, "job_completed") || strings.Count(out, "\n") != 2 {
		t.Errorf("audit log of the run:\n%s", out)
	}
	run(exitFailure, "jobs", "cancel", rep.Run)
	run(exitFailure, "jobs", "resume", rep.Run)
	if _, e := run(exitFailure, "results", "export", "--run", rep.Run, "--tree"); !strings.Contains(e, "--force") {
		t.Errorf("no advice in %q", e)
	}
	exports := filepath.Join(t.TempDir(), "exports")
	run(0, "results", "export", "--run", rep.Run, "--format", "txt,csv", "--output-layout", "flat", "--output-dir", exports)
	if got := extensions(t, filepath.Join(exports, "example.com", rep.Run)); got != ".csv .txt" {
		t.Errorf("export wrote %s", got)
	}
	for args, want := range map[string]string{
		"tree --run " + rep.Run: "└── a ?id",
		"urls":                  "https://example.com/a?id=1\n",
		"urls --program example.com --tool urlfinder": "https://example.com/a?id=1\n",
		"urls --endpoints --min-score 13":             "https://example.com/a\n",
		"top --limit 1":                               "+5 takes parameters: id",
		"wordlist --kind params":                      "id\n",
		"openapi":                                     `"/a": {`,
		"--json top":                                  `"reasons": [`,
		"--json urls --param id":                      `"registered_domain":"example.com"`,
	} {
		if out, _ := run(0, append([]string{"results"}, strings.Fields(args)...)...); !strings.Contains(out, want) {
			t.Errorf("results %s:\n%s", args, out)
		}
	}
	for _, args := range []string{"urls --tool orca", "urls --status 200", "wordlist --param nope", "routes"} {
		if out, _ := run(0, append([]string{"results"}, strings.Fields(args)...)...); strings.Contains(out, "example.com") {
			t.Errorf("results %s:\n%s", args, out)
		}
	}
}

// extensions lists the file types below dir, except for ORCA's marker file.
func extensions(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != ".orca-run" {
			out = append(out, filepath.Ext(p))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

func TestOutputFormats(t *testing.T) {
	base := setup(t)
	run := func(want int, args ...string) (runReport, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(append(base[:2:2], "--json"), args...)...)
		if code != want {
			t.Fatalf("orca %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		var rep runReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		return rep, errOut
	}
	recon := []string{"recon", "--target", "example.com", "--tools", "urlfinder", "--profile", "once"}
	for args, want := range map[string]string{
		"":                                 ".txt",
		"--tree":                           ".txt",
		"--format txt":                     ".txt",
		"--format json":                    ".json",
		"--tree --format json":             ".json",
		"--format jsonl":                   ".jsonl",
		"--format csv --tree":              ".csv",
		"--format txt,json":                ".json .txt",
		"--format .JSON --format txt,json": ".json .txt",
	} {
		rep, _ := run(0, append(recon[:len(recon):len(recon)], strings.Fields(args)...)...)
		if got := extensions(t, rep.Output); got != want {
			t.Errorf("recon %s wrote %s, want %s", args, got, want)
		}
		reported := strings.Fields("." + strings.Join(rep.Formats, " ."))
		slices.Sort(reported)
		if strings.Join(reported, " ") != want {
			t.Errorf("recon %s reported the formats %q", args, rep.Formats)
		}
	}
	if rep, _ := run(0, append(recon[:len(recon):len(recon)], "--no-export")...); rep.Output != "" || rep.Formats != nil {
		t.Errorf("--no-export reported %+v", rep)
	}

	// Resuming keeps the formats of the run unless told otherwise.
	fail := filepath.Join(filepath.Dir(base[1]), "fail")
	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	broken, _ := run(exitFailure, append(recon[:len(recon):len(recon)], "--format", "json")...)
	if got := extensions(t, broken.Output); got != ".json" {
		t.Errorf("a failed run wrote %s", got)
	}
	if rep, _ := run(exitFailure, "jobs", "resume", broken.Run); extensions(t, rep.Output) != ".json" {
		t.Errorf("resuming changed the format to %s", extensions(t, rep.Output))
	}
	if rep, _ := run(exitFailure, "jobs", "resume", broken.Run, "--format", "csv"); extensions(t, rep.Output) != ".csv" {
		t.Errorf("--format was ignored when resuming: %s", extensions(t, rep.Output))
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	if rep, _ := run(0, "jobs", "resume", broken.Run); extensions(t, rep.Output) != ".csv" || rep.Stats.UniqueURLs != 1 {
		t.Errorf("resumed run %+v wrote %s", rep, extensions(t, rep.Output))
	}
}

func TestReport(t *testing.T) {
	base := setup(t)
	run := func(want int, args ...string) (runReport, string) {
		t.Helper()
		code, out, errOut := orca(t, "", append(append(base[:2:2], "--json"), args...)...)
		var rep runReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil || code != want {
			t.Fatalf("orca %v exited with %d, want %d, %v\n%s%s", args, code, want, err, out, errOut)
		}
		return rep, errOut
	}
	// written lists the report files that exist, and checks that ORCA names
	// exactly these.
	written := func(rep runReport) string {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(rep.Output, "report.*"))
		if err != nil {
			t.Fatal(err)
		}
		named := slices.Sorted(slices.Values(rep.Report))
		if !slices.Equal(files, named) || (rep.Leads != nil) != (len(files) > 0) {
			t.Errorf("wrote %q, but reported %q with leads %v", files, named, rep.Leads)
		}
		for i := range files {
			files[i] = filepath.Ext(files[i])
		}
		return strings.Join(files, " ")
	}
	recon := []string{"recon", "--target", "example.com", "--tools", "urlfinder", "--profile", "once"}
	with := func(args string) []string { return append(recon[:len(recon):len(recon)], strings.Fields(args)...) }
	for args, want := range map[string][2]string{ // result files, report files
		"":                                {".txt", ""},
		"--report":                        {".txt", ".html"},
		"--report --tree --format csv":    {".csv", ".html"},
		"--report-format md":              {".txt", ".md"},
		"--report --report-format md,csv": {".txt", ".csv .md"},
		"--report-format html,json --report-format .CSV --format jsonl": {".jsonl", ".csv .html .json"},
	} {
		rep, _ := run(0, with(args)...)
		reports := written(rep)
		for _, f := range rep.Report { // the other files follow --format alone
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
		if got := extensions(t, rep.Output); got != want[0] || reports != want[1] {
			t.Errorf("recon %s wrote %s and the report %s, want %s", args, got, reports, want)
		}
	}

	// The result for people names the report too.
	code, out, _ := orca(t, "", append(base[:2:2], with("--report")...)...)
	if code != 0 || !strings.Contains(out, "report.html\n") || !strings.Contains(out, "0 high, 0 medium and 1 low priority, to check by hand") {
		t.Errorf("exit code %d\n%s", code, out)
	}

	// Resuming keeps the report of the run unless told otherwise.
	fail := filepath.Join(filepath.Dir(base[1]), "fail")
	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	broken, _ := run(exitFailure, with("--report-format md")...)
	for _, c := range []struct{ args, want string }{{"", ".md"}, {"--report-format json", ".json"}, {"--format csv", ".json"}, {"--report", ".html"}} {
		rep, _ := run(exitFailure, append([]string{"jobs", "resume", broken.Run}, strings.Fields(c.args)...)...)
		if got := written(rep); got != c.want {
			t.Errorf("resume %s wrote the report %s, want %s", c.args, got, c.want)
		}
	}
	plain, _ := run(exitFailure, recon...)
	if rep, _ := run(exitFailure, "jobs", "resume", plain.Run); written(rep) != "" {
		t.Errorf("resuming added a report: %q", rep.Report)
	}

	// An export writes the directory alone to standard output.
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	done, _ := run(0, recon...)
	dir := t.TempDir()
	code, out, errOut := orca(t, "", append(base[:2:2], "results", "export", "--run", done.Run, "--report", "--output-dir", dir)...)
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, dir) || !strings.Contains(errOut, "report.html") {
		t.Errorf("exit code %d\n%s\n%s", code, out, errOut)
	}
	page, err := os.ReadFile(filepath.Join(strings.TrimSpace(out), "report.html"))
	if err != nil || !bytes.Contains(page, []byte("ORCA requested none of these pages itself")) {
		t.Errorf("the report does not say what it is missing: %v", err)
	}
}

// A resumed run writes the same results as before, wherever it is resumed.
func TestResumeKeepsTheOutput(t *testing.T) {
	base := setup(t)
	fail := filepath.Join(filepath.Dir(base[1]), "fail")
	broken := func(args string) runReport {
		t.Helper()
		if err := os.WriteFile(fail, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := orca(t, "", append(append(base[:2:2], "--json", "recon", "--target", "example.com", "--tools", "urlfinder", "--profile", "once"),
			strings.Fields(args)...)...)
		var rep runReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil || code != exitFailure {
			t.Fatalf("exit code %d, %v\n%s%s", code, err, out, errOut)
		}
		if err := os.Remove(fail); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	resume := func(run, args string) runReport {
		t.Helper()
		code, out, errOut := orca(t, "", append(append(base[:2:2], "--json", "jobs", "resume", run), strings.Fields(args)...)...)
		var rep runReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 0 {
			t.Fatalf("exit code %d, %v\n%s%s", code, err, out, errOut)
		}
		return rep
	}
	layout := func(rep runReport) string {
		if _, err := os.Stat(filepath.Join(rep.Output, "example.com", "example.com")); err == nil {
			return "tree"
		}
		return "flat"
	}

	t.Chdir(t.TempDir())
	const options = "--tree --format json,csv --report-format md --output-dir here"
	first := broken(options)
	parent, err := os.Stat(filepath.Dir(first.Output))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	second := resume(first.Run, "")
	if same, err := os.Stat(filepath.Dir(second.Output)); err != nil || !os.SameFile(parent, same) ||
		filepath.Base(second.Output) != filepath.Base(first.Output) || layout(second) != "tree" || extensions(t, second.Output) != ".csv .json .md" {
		t.Errorf("wrote %s in the layout %s to %s, first to %s", extensions(t, second.Output), layout(second), second.Output, first.Output)
	}

	first, dir := broken(options), t.TempDir()
	second = resume(first.Run, "--output-layout flat --format txt --output-dir "+dir)
	if !strings.HasPrefix(second.Output, dir) || layout(second) != "flat" || extensions(t, second.Output) != ".md .txt" {
		t.Errorf("options were ignored: wrote %s in the layout %s to %s", extensions(t, second.Output), layout(second), second.Output)
	}

	if rep := resume(broken("--no-export").Run, ""); rep.Output != "" {
		t.Errorf("resuming a run without results wrote %s", rep.Output)
	}
	if rep := resume(broken("--no-export").Run, "--format csv"); extensions(t, rep.Output) != ".csv" {
		t.Errorf("wrote %s", extensions(t, rep.Output))
	}
}

func TestFormatErrors(t *testing.T) {
	base := setup(t)
	recon := "recon --tools urlfinder --target example.com "
	for args, want := range map[string]string{
		recon + "--format xml":                   `unsupported format "xml"; use one or more of txt, json, jsonl, csv`,
		recon + "--format txt,xml":               `unsupported format "xml"`,
		recon + "--format=":                      "a format is empty",
		recon + "--format txt, json":             "a format is empty",
		recon + "--format txt json":              "separate formats with commas, as in --format txt,json",
		recon + "--format":                       "flag needs an argument",
		recon + "--format json --no-export":      "--format conflicts with --no-export",
		recon + "stray":                          "unknown command",
		"jobs resume x --format xml":             `unsupported format "xml"`,
		"jobs resume x --format txt --no-export": "--format conflicts with --no-export",
		"results export --run x --format xml":    `unsupported format "xml"`,
		recon + "--report-format pdf":            `unsupported format "pdf"; use one or more of html, md, json, csv`,
		recon + "--report-format=":               "a format is empty",
		recon + "--report html":                  `choose the formats of the report with --report-format html`,
		recon + "--report html,csv":              `with --report-format html,csv`,
		recon + "--report --no-export":           "--report conflicts with --no-export",
		recon + "--report-format md --no-export": "--report conflicts with --no-export",
		"jobs resume x --report --no-export":     "--report conflicts with --no-export",
		"results export --run x --format a b":    `unsupported format "a"`,
	} {
		code, out, errOut := orca(t, "", append(base[:2:2], strings.Fields(args)...)...)
		if code != exitUsage || out != "" || !strings.Contains(errOut, want) {
			t.Errorf("orca %s exited with %d and %q, want %q\n%s", args, code, errOut, want, out)
		}
	}
	// All of these are refused before anything is stored or written.
	if _, out, _ := orca(t, "", append(base[:2:2], "program", "list")...); strings.Contains(out, "example") {
		t.Errorf("a refused run left a program behind:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(base[1]), "results")); !os.IsNotExist(err) {
		t.Errorf("a refused run wrote results: %v", err)
	}
}

func TestUsageErrors(t *testing.T) {
	base := setup(t)
	bad := filepath.Join(t.TempDir(), "t.txt")
	if err := os.WriteFile(bad, []byte("*.example.com\nexample.com/path\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		code int
		args string
	}{
		{exitUsage, "recon --tools urlfinder"},
		{exitUsage, "recon --tools urlfinder --input " + bad},
		{exitUsage, "recon --tools urlfinder --target example.com/path"},
		{exitUsage, "recon --tools urlfinder --target example.com --program nope --add-to-scope"},
		{exitUsage, "recon --tools urlfinder --target example.com --program nope"},
		{exitUsage, "recon --tools nmap --target example.com"},
		{exitUsage, "recon --profile nope --target example.com"},
		{exitUsage, "recon --tools urlfinder --target example.com --tree --output-layout flat"},
		{exitUsage, "recon --tools urlfinder --target example.com --output-layout cube"},
		{exitUsage, "recon --bogus"},
		{exitUsage, "bogus"},
		{exitUsage, "jobs bogus"},
		{exitUsage, "jobs status"},
		{exitUsage, "jobs resume a b"},
		{exitUsage, "program create"},
		{exitUsage, "scope list"},
		{exitUsage, "results tree --run x --program y"},
		{exitUsage, "results urls --status 2x"},
		{exitUsage, "results urls --group nope"},
		{exitUsage, "results urls --match ("},
		{exitUsage, "results routes --match ("},
		{exitUsage, "results urls --tool nmap"},
		{exitUsage, "results top --limit 0"},
		{exitUsage, "results diff --list bogus"},
		{exitUsage, "results diff --limit -1"},
		{exitFailure, "results diff"},
		{exitUsage, "monitor --once"},
		{exitUsage, "monitor --program acme"},
		{exitUsage, "monitor --program acme --once --every 24h"},
		{exitUsage, "monitor --program acme --every 5s"},
		{exitUsage, "monitor --program acme --once --keep 1"},
		{exitUsage, "monitor --test-notification"},
		{exitFailure, "monitor --program nope --once"},
		{exitFailure, "jobs delete nope"},
		{exitUsage, "results wordlist --kind bogus"},
		{exitFailure, "results tree"},
		{exitUsage, "version x"},
		{exitUsage, "program create ../x"},
		{exitUsage, "--log-level loud version"},
		{exitFailure, "jobs status nope"},
		{0, "program create acme"},
		{exitScope, "recon --tools urlfinder --target example.com --program acme"},
		{exitUsage, "scope add --program acme --include *"},
		{exitUsage, "scope add --program acme --include *.co.uk"},
		{exitUsage, "recon --tools urlfinder --target co.uk --include-subdomains"},
		{exitFailure, "audit --run nope"},
		{exitFailure, "results urls --program nope"},
		{exitUsage, "recon --tools urlfinder --target example.com --program acme --include-subdomains"},
		{0, "version"},
		{0, "--version"},
		{0, "jobs"},
	} {
		code, out, errOut := orca(t, "", append(base[:2:2], strings.Fields(c.args)...)...)
		if code != c.code || (code != 0 && errOut == "") {
			t.Errorf("orca %s exited with %d, want %d\n%s%s", c.args, code, c.code, out, errOut)
		}
	}
	if _, out, _ := orca(t, "", append(base[:2:2], "program", "list")...); strings.Contains(out, "example") {
		t.Errorf("a refused run left a program behind:\n%s", out)
	}
}

func TestSubdomainList(t *testing.T) {
	base := setup(t)
	recon := func(want int, stdin string, args ...string) (runReport, string) {
		t.Helper()
		args = append(append(base[:2:2], "recon", "--tools", "urlfinder", "--tree", "--input", "-"), args...)
		code, out, errOut := orca(t, stdin, args...)
		if code != want {
			t.Fatalf("exited with %d, want %d\n%s%s", code, want, out, errOut)
		}
		var rep runReport
		if _, dir, ok := strings.Cut(out, "Results "); ok {
			dir, _, _ = strings.Cut(dir, "\n")
			rep.Output = strings.TrimSpace(dir)
		}
		return rep, errOut
	}
	scopeOf := func(program string) string {
		t.Helper()
		code, out, errOut := orca(t, "", append(base[:2:2], "scope", "list", "--program", program)...)
		if code != 0 {
			t.Fatal(errOut)
		}
		return strings.Join(strings.Fields(strings.TrimPrefix(out, "ACTION")), " ")
	}

	// The scope is exactly the list.
	rep, _ := recon(0, "# from a file\nExample.com\napi.example.com\nexample.com\n*.example.com\nhttps://www.example.com/app/x?q=1\n", "--format", "jsonl,txt")
	if got, want := scopeOf("example.com"), "RULE include api.example.com include example.com include https://www.example.com/app/"; got != want {
		t.Errorf("scope is %q, want %q", got, want)
	}
	b, err := os.ReadFile(filepath.Join(rep.Output, "hosts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(string(b)) {
		var h export.Host
		if err := json.Unmarshal([]byte(line), &h); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %d", h.Host, h.Status, h.URLs))
	}
	if want := []string{"api.example.com archives_only 0", "example.com archives_only 1", "www.example.com skipped 1"}; !slices.Equal(got, want) {
		t.Errorf("hosts %q, want %q", got, want)
	}

	// The hosts file is itself an input list.
	hosts, err := os.ReadFile(filepath.Join(rep.Output, "hosts.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "# host\tstatus\turls\tdetail\napi.example.com\tarchives_only\t0\n"; !strings.HasPrefix(string(hosts), want) {
		t.Errorf("hosts.txt %q", hosts)
	}
	if again, msg := recon(0, string(hosts)); extensions(t, again.Output) != ".txt" || strings.Contains(msg, "Skipped \"api.example.com") {
		t.Errorf("hosts.txt as input: %q", msg)
	}

	// Long lists of skipped targets point to a file that exists.
	list := "example.com\n"
	for i := range 12 {
		list += fmt.Sprintf("*.s%d.example.com\n", i)
	}
	if rep, msg := recon(0, list); !strings.Contains(msg, "summary.txt lists all") {
		t.Errorf("no pointer in %q", msg)
	} else if b, err := os.ReadFile(filepath.Join(rep.Output, "summary.txt")); err != nil || !strings.Contains(string(b), "\"*.s11.example.com\": wildcards are scope rules") {
		t.Errorf("summary.txt %q %v", b, err)
	}

	// A longer list does not widen an existing scope by itself.
	if _, msg := recon(0, "example.com\nnew.example.com\n"); !strings.Contains(msg, "Skipped \"new.example.com\"") || !strings.Contains(msg, "--add-to-scope") {
		t.Errorf("no advice in %q", msg)
	}
	if code, _, errOut := orca(t, "", append(base[:2:2], "scope", "add", "--program", "example.com", "--exclude", "admin.example.com")...); code != 0 {
		t.Fatal(errOut)
	}
	if _, msg := recon(0, "new.example.com\nadmin.example.com\n", "--add-to-scope"); !strings.Contains(msg, "\"admin.example.com\": excluded by rule") {
		t.Errorf("an exclusion was overridden: %q", msg)
	}
	if got := scopeOf("example.com"); !strings.Contains(got, "include new.example.com") {
		t.Errorf("scope is %q", got)
	}

	// Several registered domains, in the encoding of a PowerShell redirect.
	utf16 := "\xff\xfe"
	for _, c := range "a.example.org\r\nexample.co.uk\r\n192.0.2.7\r\n" {
		utf16 += string([]byte{byte(c), 0})
	}
	recon(0, utf16, "--include-subdomains")
	if got, want := scopeOf("example.co.uk-and-2-more"), "RULE include *.a.example.org include *.example.co.uk include 192.0.2.7/32 include a.example.org include example.co.uk"; got != want {
		t.Errorf("scope is %q, want %q", got, want)
	}
}

func TestBanner(t *testing.T) {
	none := func(string) string { return "" }
	for args, want := range map[string]bool{
		"":                                   true,
		"recon --target example.test":        true,
		"--help":                             true,
		"results top --json":                 true,
		"--no-banner results top":            false,
		"results top --no-banner":            false,
		"results top --no-banner=true":       false,
		"results top --no-banner=false":      true,
		"program create -- --no-banner":      true,
		"completion bash":                    false,
		"__complete results t":               false,
		"__completeNoDesc results --no-bann": false,
	} {
		if got := wantsBanner(strings.Fields(args), none); got != want {
			t.Errorf("orca %s: banner %t, want %t", args, got, want)
		}
	}
	if wantsBanner(nil, func(name string) string { return map[string]string{"ORCA_NO_BANNER": "1"}[name] }) {
		t.Error("ORCA_NO_BANNER=1 shows the banner")
	}
	if code, _, errOut := orca(t, "", "--no-banner", "version"); code != 0 || errOut != "" {
		t.Errorf("exit code %d, %s", code, errOut)
	}
}
