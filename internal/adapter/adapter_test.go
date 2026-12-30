//go:build unix

package adapter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Lines captured from katana v1.9.0, gospider v1.1.6 and urlfinder v0.0.3.
func TestParse(t *testing.T) {
	cases := []struct {
		tool, line string
		want       []Finding
		err        bool
	}{
		{"katana", `{"timestamp":"2026-12-30T19:04:25.72Z","request":{"method":"GET","endpoint":"http://127.0.0.1:18080/"},"response":{"status_code":200}}`,
			[]Finding{{URL: "http://127.0.0.1:18080/", Source: "seed"}}, false},
		{"katana", `{"timestamp":"2026-12-30T19:04:25.72Z","request":{"method":"GET","endpoint":"http://out.test/o","tag":"a","attribute":"href","source":"http://127.0.0.1:18080/"},"error":"out of scope"}`,
			[]Finding{{URL: "http://out.test/o", Source: "a:href", Parent: "http://127.0.0.1:18080/"}}, false},
		{"katana", `not json`, nil, true},
		{"katana", `{"error":"x"}`, nil, true},
		{"gospider", `{"input":"http://e.test","source":"body","type":"form","output":"http://e.test/a?x=1","status":0,"length":0}`,
			[]Finding{{URL: "http://e.test/a?x=1", Source: "body"}}, false},
		{"gospider", `{"input":"http://e.test","source":"http://e.test/static/app.js","type":"linkfinder","output":"/api/v2/profile","status":0,"length":0}`, nil, false},
		{"gospider", `{"input":"http://e.test","source":"http://e.test/static/app.js","type":"linkfinder","output":"http://e.test/api/v2/profile","status":0,"length":0}`,
			[]Finding{{URL: "http://e.test/api/v2/profile", Source: "linkfinder", Parent: "http://e.test/static/app.js"}}, false},
		{"gospider", `{"input":"http://e.test","source":"robots","type":"url","output":"http://e.test/r","status":0,"length":0}`,
			[]Finding{{URL: "http://e.test/r", Source: "robots"}}, false},
		{"gospider", `{"input":"http://e.test","source":"body","type":"subdomain","output":"api.e.test","status":0,"length":0}`, nil, false},
		{"gospider", `[url] - [code-200] - http://e.test/static/app.js`, []Finding{{URL: "http://e.test/static/app.js", Source: "javascript"}}, false},
		{"gospider", `panic: something`, nil, true},
		{"gospider", `{"type":"new-kind","output":"http://e.test/"}`, nil, true},
		{"urlfinder", `{"url":"https://e.test/q","input":"e.test","sources":["waybackarchive","commoncrawl"]}`,
			[]Finding{{URL: "https://e.test/q", Source: "commoncrawl"}, {URL: "https://e.test/q", Source: "waybackarchive"}}, false},
		{"urlfinder", `{"input":"e.test"}`, nil, true},
	}
	for _, c := range cases {
		a, err := Get(c.tool)
		if err != nil {
			t.Fatal(err)
		}
		got, err := a.Parse([]byte(c.line))
		if (err != nil) != c.err || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s\n got %+v, %v\nwant %+v", c.tool, c.line, got, err, c.want)
		}
	}
}

func TestCommandsCarrySeedVerbatimAndOnlyKnownFlags(t *testing.T) {
	for _, name := range Names() {
		a, _ := Get(name)
		s := Spec{Seed: "https://e.test/a,b;$(id)?x=`1`&y=--proxy", Depth: 3, Concurrency: 5, RatePerSec: 2, Timeout: 5 * time.Minute,
			JavaScript: true, Headless: true, ProxyURL: "http://127.0.0.1:1", WorkDir: t.TempDir()}
		if a.Mode() == Passive {
			s.Seed = "e.test"
		}
		args, err := a.Command(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, arg := range args {
			flag, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if strings.HasPrefix(arg, "-") && !slices.Contains(a.RequiredFlags(), flag) {
				t.Errorf("%s uses %s without checking that the tool supports it", name, arg)
			}
		}
		if name == "katana" { // passed through a file, because -list splits at commas
			b, err := os.ReadFile(args[slices.Index(args, "-list")+1])
			if err != nil || string(b) != s.Seed+"\n" {
				t.Errorf("seed file %q %v", b, err)
			}
		} else if !slices.Contains(args, s.Seed) {
			t.Errorf("%s args lack the seed: %v", name, args)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, name := range []string{"katana", "gospider"} {
		a, _ := Get(name)
		if a.Validate(Spec{Seed: "https://e.test/"}) == nil {
			t.Errorf("%s accepted a run without the scope proxy", name)
		}
	}
	g, _ := Get("gospider")
	if g.Validate(Spec{Seed: "http://localhost/", ProxyURL: "x"}) == nil {
		t.Error("gospider accepted a host it cannot crawl")
	}
	u, _ := Get("urlfinder")
	if u.Validate(Spec{Seed: "https://e.test/"}) == nil {
		t.Error("urlfinder accepted a URL")
	}
}

// script installs a fake urlfinder; its output format is the simplest one.
func script(t *testing.T, body string) (Adapter, string, Spec) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	a, _ := Get("urlfinder")
	return a, p, Spec{Seed: "e.test", Timeout: 10 * time.Second, WorkDir: t.TempDir()}
}

func TestRunStreamsAndReportsProblems(t *testing.T) {
	t.Setenv("ORCA_TEST_SECRET", "x")
	a, p, s := script(t, `echo '{"url":"https://e.test/1"}'; echo garbage; printf '{"url":"https://e.test/%s"}\n' "${ORCA_TEST_SECRET:-clean}"
head -c 1100000 /dev/zero | tr '\0' 'a'; echo
printf '[\033[33mWRN\033[0m] Could not run source commoncrawl: timeout\n' >&2
printf '{"url":"https://e.test/last"}'
echo 'fatal: \033[31mbad\033[0m' >&2; exit 3`)
	var got []string
	res, err := Run(t.Context(), a, p, s, func(f Finding) error { got = append(got, f.URL); return nil })
	if !slices.Equal(got, []string{"https://e.test/1", "https://e.test/clean", "https://e.test/last"}) {
		t.Errorf("findings %v", got)
	}
	if res.Lines != 5 || res.Unparsed != 2 || res.Findings != 3 || !slices.Equal(res.Warnings, []string{"source commoncrawl failed"}) {
		t.Errorf("result %+v", res)
	}
	if err == nil || !strings.Contains(err.Error(), "fatal:") || strings.ContainsRune(err.Error(), '\x1b') {
		t.Errorf("error %q", err)
	}
}

func TestTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "alive")
	a, p, s := script(t, `echo '{"url":"https://e.test/1"}'
(trap '' TERM; sleep 1.5; echo x > `+marker+`) &
sleep 30`)
	s.Timeout = 300 * time.Millisecond
	start := time.Now()
	res, err := Run(t.Context(), a, p, s, func(Finding) error { return nil })
	if err != nil || !res.TimedOut || res.Findings != 1 {
		t.Errorf("%+v %v", res, err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestCancelAndEmitError(t *testing.T) {
	a, p, s := script(t, `while :; do echo '{"url":"https://e.test/1"}'; done`)
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	_, err := Run(ctx, a, p, s, func(Finding) error {
		if n++; n == 1000 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	full := errors.New("disk full")
	if _, err := Run(t.Context(), a, p, s, func(Finding) error { return full }); !errors.Is(err, full) {
		t.Errorf("emit error: %v", err)
	}
}

func TestDetect(t *testing.T) {
	a, p, _ := script(t, `case "$1" in
-version) echo 'Current Version: v9.1.0' >&2;;
*) printf '   -d, -list string[]  x\n   -j, -jsonl  x\n'; exit 1;; esac`)
	info, err := Detect(t.Context(), a, p)
	if !errors.Is(err, ErrPermanent) || info.Version != "v9.1.0" || !slices.Contains(info.Missing, "max-time") || slices.Contains(info.Missing, "list") {
		t.Errorf("%+v %v", info, err)
	}
	if _, err := Detect(t.Context(), a, "/nonexistent/tool"); !errors.Is(err, ErrPermanent) {
		t.Errorf("missing tool: %v", err)
	}
}
