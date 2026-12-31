package export

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

func dataset(t *testing.T, state model.JobState, entries ...string) (*store.SQLite, model.Job) {
	t.Helper()
	s, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "orca.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.CreateProgram(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	j := model.Job{ID: "run-20261230-120000", ProgramID: p.ID, State: state, Profile: "quick", Settings: []byte("{}"), CreatedAt: time.UnixMilli(1000)}
	var b model.Batch
	for i, e := range entries {
		raw, tools, _ := strings.Cut(e, " ")
		u, err := urlx.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if tools == "" {
			tools = "katana"
		}
		for tool := range strings.SplitSeq(tools, ",") {
			b.Discoveries = append(b.Discoveries, model.Discovery{URL: u, Tool: tool, Source: "body", Seen: time.UnixMilli(int64(5000 + i))})
		}
	}
	b.Rejected = []model.Rejected{{URL: "https://out.test/?token=abc", Tool: "katana", Reason: "no include rule matches"}}
	if err := s.CreateJob(t.Context(), &j, nil, nil, b); err != nil {
		t.Fatal(err)
	}
	if j, err = s.Job(t.Context(), j.ID); err != nil {
		t.Fatal(err)
	}
	return s, j
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTreeLayout(t *testing.T) {
	s, j := dataset(t, model.JobCompleted,
		"https://example.com/ katana",
		"https://api.example.com/v1/users?id=1 katana,gospider,urlfinder",
		"https://api.example.com/v1/users?id=2&q=a katana",
		"https://api.example.com/v1/users-list katana",
		"http://api.example.com:8080/v1/ gospider",
		"https://api.example.com/static/app.js gospider",
		"https://api.example.org/x urlfinder",
		"https://shop.example.co.uk/x urlfinder",
		"https://bücher.example/ katana",
	)
	dir, err := Write(t.Context(), s, j, Options{Dir: t.TempDir(), Layout: "tree", ByTool: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(dir, filepath.Join("acme", "run-20261230-120000")) {
		t.Error(dir)
	}
	for _, p := range []string{"example.com/_all", "example.com/example.com", "example.com/api.example.com", "example.org/api.example.org",
		"example.co.uk/shop.example.co.uk", "xn--bcher-kva.example/xn--bcher-kva.example", "_all"} {
		for _, f := range []string{"urls.txt", "urls.jsonl", "endpoints.jsonl", "javascript.txt", "parameterized.txt", "urls.tree.txt", "urls.tree.json"} {
			read(t, dir, p, f)
		}
	}
	if n := strings.Count(read(t, dir, "_all", "urls.txt"), "\n"); n != 9 {
		t.Errorf("run level has %d URLs", n)
	}
	if n := strings.Count(read(t, dir, "example.com/_all/urls.txt"), "\n"); n != 6 {
		t.Errorf("domain level has %d URLs", n)
	}
	if got := read(t, dir, "example.com/example.com/urls.txt"); got != "https://example.com/\n" {
		t.Errorf("apex host has %q", got)
	}
	if got := read(t, dir, "example.com/api.example.com/by-tool/urlfinder.txt"); got != "https://api.example.com/v1/users?id=1\n" {
		t.Errorf("by-tool %q", got)
	}
	want := `acme/run-20261230-120000
├── example.co.uk
│   └── shop.example.co.uk
│       └── x
├── example.com
│   ├── api.example.com
│   │   ├── static
│   │   │   └── app.js
│   │   ├── v1
│   │   │   ├── users ?id&q
│   │   │   └── users-list
│   │   └── :8080
│   │       └── v1
│   └── example.com
├── example.org
│   └── api.example.org
│       └── x
└── xn--bcher-kva.example
    └── xn--bcher-kva.example
`
	if got := read(t, dir, "_all", "urls.tree.txt"); got != want {
		t.Errorf("tree:\n%s", got)
	}
	var out bytes.Buffer
	if err := Tree(t.Context(), s, j, store.Filter{}, false, &out); err != nil || out.String() != want {
		t.Errorf("results tree differs: %v\n%s", err, out.String())
	}
	var root jsonNode
	if err := json.Unmarshal([]byte(read(t, dir, "_all", "urls.tree.json")), &root); err != nil || len(root.Children) != 4 || root.Children[1].Children[0].Name != "api.example.com" {
		t.Errorf("tree json %+v %v", root, err)
	}
	// Endpoint grouping keeps variants: "/v1/users" has two, "/v1/users-list" is separate.
	eps := read(t, dir, "example.com/api.example.com/endpoints.jsonl")
	if strings.Count(eps, `"endpoint":"https://api.example.com/v1/users"`) != 1 || !strings.Contains(eps, `"params":["id","q"],"url_variants":2,"sources":["gospider","katana","urlfinder"]`) {
		t.Errorf("endpoints:\n%s", eps)
	}
}

func TestRedaction(t *testing.T) {
	s, j := dataset(t, model.JobCompleted, "https://u:hunter2@example.com/cb?token=aaa", "https://example.com/cb?token=bbb", "https://example.com/z?q=1")
	dir, err := Write(t.Context(), s, j, Options{Dir: t.TempDir(), Layout: "tree", ByTool: true, Formats: Formats})
	if err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 { // Windows has no Unix permission bits
			t.Errorf("%s is accessible to others: %v", p, fi.Mode())
		}
		if !d.IsDir() {
			for _, secret := range []string{"aaa", "bbb", "hunter2", "token=abc"} {
				if strings.Contains(read(t, p), secret) && d.Name() != "manifest.json" { // checksums are arbitrary hex
					t.Errorf("%q found in %s", secret, p)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Equal after redaction: one text line, but both records stay.
	if got := read(t, dir, "_all", "urls.txt"); got != "https://example.com/cb?token=REDACTED\nhttps://example.com/z?q=1\n" {
		t.Errorf("urls.txt %q", got)
	}
	if n := strings.Count(read(t, dir, "_all", "urls.jsonl"), "\n"); n != 3 {
		t.Errorf("%d records", n)
	}
	dir, err = Write(t.Context(), s, j, Options{Dir: t.TempDir(), Layout: "flat", IncludeSecrets: true})
	if err != nil || !strings.Contains(read(t, dir, "urls.jsonl"), "hunter2") {
		t.Errorf("explicit secrets export: %v", err)
	}
}

func TestOverwriteRules(t *testing.T) {
	s, j := dataset(t, model.JobPaused, "https://example.com/")
	o := Options{Dir: t.TempDir(), Layout: "flat"}
	dir, err := Write(t.Context(), s, j, o)
	if err != nil {
		t.Fatal(err)
	}
	if m := read(t, dir, "manifest.json"); !strings.Contains(m, `"complete": false`) || !strings.Contains(m, "orca jobs resume") {
		t.Errorf("incomplete run not marked:\n%s", m)
	}
	j.State = model.JobCompleted
	if _, err := Write(t.Context(), s, j, o); err != nil {
		t.Errorf("could not replace an incomplete export: %v", err)
	}
	if _, err := Write(t.Context(), s, j, o); !errors.Is(err, ErrExists) {
		t.Errorf("complete export replaced: %v", err)
	}
	o.Force = true
	if _, err := Write(t.Context(), s, j, o); err != nil {
		t.Errorf("force: %v", err)
	}
	// Never replace something ORCA did not write, even with force.
	if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(t.Context(), s, j, o); err == nil {
		t.Error("replaced a foreign directory")
	}
	left, _ := filepath.Glob(filepath.Join(o.Dir, "acme", ".orca-*"))
	if len(left) != 0 {
		t.Errorf("staging left behind: %v", left)
	}
}

func TestSafeNames(t *testing.T) {
	seen := map[string]string{}
	for _, h := range []string{"example.com", "_all", "by-tool", "manifest.json", "summary.json", "con", "con.example.com", "com1", "2001:db8::1",
		"2001_db8__1", "..", "a/b", `a\b`, "", strings.Repeat("a", 250), strings.Repeat("a", 251)} {
		n := safeName(h)
		if strings.ContainsAny(n, `/\:`) || n == "" || n[0] == '.' || reservedNames[n] || len(n) > 200 {
			t.Errorf("safeName(%q) = %q", h, n)
		}
		if prev, dup := seen[n]; dup {
			t.Errorf("%q and %q both map to %q", prev, h, n)
		}
		seen[n] = h
	}
	if safeName("api.example.com") != "api.example.com" {
		t.Error("ordinary host changed")
	}
}

func TestFiltersAndTraps(t *testing.T) {
	s, j := dataset(t, model.JobCompleted, "https://a.example.com/x.js gospider", "https://b.example.com/y?q=1 katana", "https://b.example.com/"+strings.Repeat("a/", 3000)+" katana")
	for name, c := range map[string]struct {
		f    store.Filter
		want int
	}{"tool": {store.Filter{Tool: "gospider"}, 1}, "host": {store.Filter{Host: "b.example.com"}, 2}, "js": {store.Filter{JavaScript: true}, 1},
		"params": {store.Filter{Params: true}, 1}, "domain": {store.Filter{Domain: "example.com"}, 3}, "none": {store.Filter{Domain: "x.y"}, 0}} {
		dir, err := Write(t.Context(), s, j, Options{Dir: t.TempDir(), Layout: "tree", Filter: c.f, Formats: Formats})
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(read(t, dir, "_all", "urls.txt"), "\n"); n != c.want {
			t.Errorf("%s: %d URLs, want %d", name, n, c.want)
		}
		var arr []any
		if err := json.Unmarshal([]byte(read(t, dir, "_all", "urls.json")), &arr); err != nil || len(arr) != c.want {
			t.Errorf("%s: urls.json has %d entries, %v", name, len(arr), err)
		}
		if n := len(read(t, dir, "_all", "urls.tree.txt")); n > 100_000 {
			t.Errorf("tree grew to %d bytes", n)
		}
	}
}

func BenchmarkExportTree(b *testing.B) {
	s, err := store.OpenSQLite(b.Context(), filepath.Join(b.TempDir(), "orca.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	p, _ := s.CreateProgram(b.Context(), "acme")
	j := model.Job{ID: "run-1", ProgramID: p.ID, State: model.JobCompleted, Settings: []byte("{}"), CreatedAt: time.Now()}
	if err := s.CreateJob(b.Context(), &j, nil, nil, model.Batch{}); err != nil {
		b.Fatal(err)
	}
	if j, err = s.Job(b.Context(), j.ID); err != nil {
		b.Fatal(err)
	}
	const n, size = 100_000, 250
	start := time.Now()
	for lo := 0; lo < n; lo += size {
		var batch model.Batch
		for i := lo; i < lo+size; i++ {
			u, err := urlx.Parse(fmt.Sprintf("https://h%d.example.com/a%d/b%d?id=%d", i%50, i%97, i%1009, i))
			if err != nil {
				b.Fatal(err)
			}
			batch.Discoveries = append(batch.Discoveries, model.Discovery{URL: u, Tool: "katana", Seen: start})
		}
		if err := s.Ingest(b.Context(), j.Seq, p.ID, batch); err != nil {
			b.Fatal(err)
		}
	}
	ingest := float64(n) / time.Since(start).Seconds()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Write(b.Context(), s, j, Options{Dir: b.TempDir(), Layout: "tree", ByTool: true}); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(ingest, "ingested_urls/s")
}
