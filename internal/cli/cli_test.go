package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
	// A passive tool that needs no network.
	tool, script := filepath.Join(dir, "urlfinder"), `#!/bin/sh
case "$1" in
-version) echo "Current Version: v0.0.3";;
-h) printf ' -list\n -jsonl\n -collect-sources\n -proxy\n -no-color\n -disable-update-check\n -max-time\n -timeout\n -field-scope\n';;
*) echo '{"url":"https://example.com/a?id=1","sources":["waybackarchive"]}'; echo '{"url":"https://out.test/","sources":["x"]}';;
esac
`
	if runtime.GOOS == "windows" {
		tool, script = tool+".bat", `@echo off
if "%1"=="-version" (echo Current Version: v0.0.3& exit /b 0)
if "%1"=="-h" (
for %%f in (list jsonl collect-sources proxy no-color disable-update-check max-time timeout field-scope) do echo  -%%f
exit /b 0
)
echo {"url":"https://example.com/a?id=1","sources":["waybackarchive"]}
echo {"url":"https://out.test/","sources":["x"]}
`
	}
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "orca.yaml")
	if err := os.WriteFile(conf, []byte("data_dir: "+dir+"/data\noutput: {dir: "+dir+"/results}\ntools: {urlfinder: {path: "+tool+"}}\n"), 0o600); err != nil {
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
	run(exitFailure, "jobs", "cancel", rep.Run)
	run(exitFailure, "jobs", "resume", rep.Run)
	if _, e := run(exitFailure, "results", "export", "--run", rep.Run, "--tree"); !strings.Contains(e, "--force") {
		t.Errorf("no advice in %q", e)
	}
	exports := filepath.Join(t.TempDir(), "exports")
	run(0, "results", "export", "--run", rep.Run, "--format", "txt,csv", "--output-layout", "flat", "--output-dir", exports)
	if _, err := os.Stat(filepath.Join(exports, "example.com", rep.Run, "urls.csv")); err != nil {
		t.Error(err)
	}
	if out, _ := run(0, "results", "tree", "--run", rep.Run); !strings.Contains(out, "└── a ?id") {
		t.Errorf("tree:\n%s", out)
	}
}

func TestUsageErrors(t *testing.T) {
	base := setup(t)
	list := filepath.Join(t.TempDir(), "t.txt")
	if err := os.WriteFile(list, []byte("example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		code int
		args string
	}{
		{exitUsage, "recon --tools urlfinder"},
		{exitUsage, "recon --tools urlfinder --input " + list},
		{exitUsage, "recon --tools urlfinder --target example.com --target example.org"},
		{exitUsage, "recon --tools urlfinder --target example.com --program nope"},
		{exitUsage, "recon --tools nmap --target example.com"},
		{exitUsage, "recon --profile nope --target example.com"},
		{exitUsage, "recon --tools urlfinder --target example.com --tree --output-layout flat"},
		{exitUsage, "recon --tools urlfinder --target example.com --output-layout cube"},
		{exitUsage, "recon --bogus"},
		{exitUsage, "program create ../x"},
		{exitUsage, "--log-level loud version"},
		{exitFailure, "jobs status nope"},
		{0, "program create acme"},
		{exitScope, "recon --tools urlfinder --target example.com --program acme"},
		{exitUsage, "scope add --program acme --include *"},
		{0, "version"},
	} {
		code, out, errOut := orca(t, "", append(base[:2:2], strings.Fields(c.args)...)...)
		if code != c.code || (code != 0 && errOut == "") {
			t.Errorf("orca %s exited with %d, want %d\n%s%s", c.args, code, c.code, out, errOut)
		}
	}
}
