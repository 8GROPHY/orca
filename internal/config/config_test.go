package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func none(string) string { return "" }

func TestPrecedenceAndProfileOverlay(t *testing.T) {
	p := write(t, `
workers: 5
output: {layout: tree}
profiles:
  standard: {depth: 7}
  mine: {tools: [katana], timeout: 45s}
`)
	c, err := Load(p, func(k string) string { return map[string]string{"ORCA_WORKERS": "9"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Workers != 9 || c.Output.Layout != "tree" || c.Output.Dir != "results" || !c.Output.ByTool {
		t.Errorf("merged config %+v", c)
	}
	if s := c.Profiles["standard"]; s.Depth != 7 || s.Retries != 2 || len(s.Tools) != 4 {
		t.Errorf("standard %+v", s)
	}
	if m := c.Profiles["mine"]; len(m.Tools) != 1 || time.Duration(m.Timeout) != 45*time.Second || m.MaxRequestsPerHost != 5000 {
		t.Errorf("mine %+v", m)
	}
}

func TestRejectsBadConfig(t *testing.T) {
	for _, s := range []string{
		"wrkers: 3", "profiles: {standard: {dept: 3}}", "profiles: {standard: {depth: 0}}", "workers: 0",
		"output: {layout: cube}", "resolve: {a.test: nope}", "profiles: {'../x': {depth: 2}}",
	} {
		c, err := Load(write(t, s), none)
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestExampleFileIsValid(t *testing.T) {
	c, err := Load("../../configs/orca.example.yaml", none)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestWritesNeedASetting(t *testing.T) {
	c, err := Load(write(t, "programs:\n  lab: {allow_write_methods: true}\n  acme: {rate_per_host: 1}\n"), none)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Programs["lab"].AllowWriteMethods || c.Programs["acme"].AllowWriteMethods || c.Programs["unknown"].AllowWriteMethods {
		t.Errorf("%+v", c.Programs)
	}
}

func TestProgramCeilingsOnlyLower(t *testing.T) {
	p := Default().Profiles["standard"].Capped(Program{RatePerHost: 2, RateTotal: 1e6})
	if p.RatePerHost != 2 || p.RateTotal != 50 {
		t.Errorf("%+v", p)
	}
}

func TestHeaders(t *testing.T) {
	env := func(k string) string { return map[string]string{"TOK": "s3cret"}[k] }
	h, err := Program{Headers: map[string]string{"X-Bounty": "me ${TOK}"}}.ExpandHeaders(env)
	if err != nil || h.Get("x-bounty") != "me s3cret" {
		t.Fatalf("%v %v", h, err)
	}
	for k, v := range map[string]string{"X-A": "${NOPE}", "Host": "x", "X B": "x", "X-C": "a\r\nb: c"} {
		if _, err := (Program{Headers: map[string]string{k: v}}).ExpandHeaders(env); err == nil {
			t.Errorf("accepted %s: %q", k, v)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, s := range []string{"", "..", "a/b", ".hid", "A", "a..b", "a.", strings.Repeat("a", 65), "_all"} {
		if ValidName(s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if err := ValidName("example-program.1"); err != nil {
		t.Error(err)
	}
}
