package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// observe adds a response, with the patterns that its content matched.
func observe(t *testing.T, s *store.SQLite, j model.Job, raw string, status int, matches ...model.ContentMatch) {
	t.Helper()
	u, err := urlx.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(t.Context(), j.Seq, j.ProgramID, model.Batch{
		Observations: []model.Observation{{URL: u, Method: "GET", Status: status}},
		Contents:     []model.Content{{URL: u, Method: "GET", Status: status, State: model.ContentRead, Matches: matches}},
	}); err != nil {
		t.Fatal(err)
	}
}

// jsonReport is the part of report.json that the tests look at.
type jsonReport struct {
	Notice   string
	Redacted bool
	Totals   report.Totals
	Coverage []string
	Groups   []struct {
		ID        string
		Endpoints int
	}
	Hosts []struct {
		Host      string
		Endpoints int
	}
	Rules []struct {
		ID, Grep string
		Leads    []struct {
			Priority, Target, Evidence string
			Line, Endpoints            int
		}
	}
	Internal []struct {
		ID     string
		Values []struct {
			Value string
			Known bool `json:"in_results"`
			Pages int
			On    []struct {
				URL  string
				Line int
			} `json:"found_on"`
		}
	} `json:"internal_details"`
	Endpoints []struct {
		Endpoint, Priority string
		Found              []report.Found
		Groups, Rules      []string
		Variants           int `json:"url_variants"`
	}
}

func parseReport(t *testing.T, dir string) (r jsonReport) {
	t.Helper()
	if err := json.Unmarshal([]byte(read(t, dir, "report.json")), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// leads lists the targets of a rule with their priority.
func (r jsonReport) leads(rule string) (out []string) {
	for _, x := range r.Rules {
		if x.ID == rule {
			for _, l := range x.Leads {
				out = append(out, l.Priority+" "+l.Target)
			}
		}
	}
	return out
}

func write(t *testing.T, s store.Store, j model.Job, o Options) string {
	t.Helper()
	o.Dir = t.TempDir()
	if o.Layout == "" {
		o.Layout = "flat"
	}
	dir, err := Write(t.Context(), s, j, o)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReportOnlyOnRequest(t *testing.T) {
	s, j := dataset(t, model.JobCompleted, "https://example.com/login", "https://api.example.com/v1/users")
	for _, layout := range []string{"flat", "tree"} {
		plain := write(t, s, j, Options{Layout: layout, Formats: []string{"txt"}})
		without := files(t, plain)
		if slices.ContainsFunc(without, func(f string) bool { return strings.Contains(f, "report") }) {
			t.Errorf("%s: a report that nobody asked for: %q", layout, without)
		}
		for _, formats := range [][]string{{"html"}, {"json", "csv"}, report.Formats} {
			dir := write(t, s, j, Options{Layout: layout, Formats: []string{"txt"}, Report: formats})
			want := slices.Clone(without)
			for _, f := range formats {
				want = append(want, "report."+f)
			}
			slices.Sort(want)
			if got := files(t, dir); !slices.Equal(got, want) {
				t.Errorf("%s %q: files %q, want %q", layout, formats, got, want)
			}
			for _, f := range without { // the report changes no result
				if f != markerName && read(t, dir, f) != read(t, plain, f) {
					t.Errorf("%s %q: %s changed", layout, formats, f)
				}
			}
			if _, got := EarlierFormats(filepath.Dir(filepath.Dir(dir)), j); !slices.Equal(got, formats) {
				t.Errorf("a resumed run would write %q, want %q", got, formats)
			}
		}
	}
	if _, got := EarlierFormats(filepath.Dir(filepath.Dir(write(t, s, j, Options{Formats: []string{"txt"}}))), j); len(got) != 0 {
		t.Errorf("a resumed run would add a report: %q", got)
	}
}

func TestReportContent(t *testing.T) {
	s, j := dataset(t, model.JobCompleted, "https://example.com/", "https://example.com/admin/users", "https://example.com/admin/roles",
		"https://example.com/order?id=1", "https://example.com/order?id=2", "https://api.example.com/v1/users", "https://example.com/.env",
		"https://example.com/phpinfo.php", "https://example.com/static/app.js")
	observe(t, s, j, "https://example.com/.env", 200)
	observe(t, s, j, "https://example.com/phpinfo.php", 404)
	observe(t, s, j, "https://example.com/static/app.js", 200, model.ContentMatch{Rule: "cloud-credential", Evidence: "AWS AKIA…ZAM2", Line: 12, Count: 1})
	// Opened by a crawler that did not list it, and sorted before, between and
	// after the listed URLs.
	observe(t, s, j, "https://a.example.com/debug", 200, model.ContentMatch{Rule: "error-details", Evidence: "Traceback", Line: 1, Count: 1})
	observe(t, s, j, "https://example.com/hidden", 200, model.ContentMatch{Rule: "jwt", Evidence: "eyJh…abcd", Line: 2, Count: 1})
	observe(t, s, j, "https://zz.example.org/last", 200, model.ContentMatch{Rule: "jwt", Evidence: "eyJh…efgh", Line: 3, Count: 1})
	observe(t, s, j, "https://example.com/plain", 200) // nothing to report

	r := parseReport(t, write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats}))
	for rule, want := range map[string][]string{
		"secret-file":      {"high https://example.com/.env"},
		"debug":            {"low https://example.com/phpinfo.php"},
		"cloud-credential": {"high https://example.com/static/app.js"},
		"admin":            {"medium https://example.com/admin/"},
		"error-details":    {"medium https://a.example.com/debug"},
		"jwt":              {"medium https://example.com/hidden", "medium https://zz.example.org/last"},
		"graphql":          nil,
	} {
		got := r.leads(rule)
		if rule == "admin" && len(got) == 1 {
			got[0] = strings.TrimSuffix(got[0], "/") + "/"
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", rule, got, want)
		}
	}
	if !strings.Contains(r.Notice, "none of them is a confirmed vulnerability") || !r.Redacted {
		t.Errorf("notice %q, redacted %v", r.Notice, r.Redacted)
	}
	// The totals agree with the lists.
	if r.Totals.Endpoints != 11 || r.Totals.URLs != 12 || len(r.Endpoints) != 11 || r.Totals.Hosts != 4 || len(r.Hosts) != 4 {
		t.Errorf("totals %+v, %d endpoints, %d hosts", r.Totals, len(r.Endpoints), len(r.Hosts))
	}
	leads, onHosts, inGroup := 0, 0, map[string]int{}
	for _, x := range r.Rules {
		leads += len(x.Leads)
		if x.Grep == "" && x.ID != "server-error" {
			t.Errorf("%s has no grep command", x.ID)
		}
	}
	for _, h := range r.Hosts {
		onHosts += h.Endpoints
	}
	seen := map[string]bool{}
	for _, e := range r.Endpoints {
		if seen[e.Endpoint] {
			t.Errorf("%s is listed twice", e.Endpoint)
		}
		seen[e.Endpoint] = true
		if len(e.Groups) == 0 {
			t.Errorf("%s is in no group", e.Endpoint)
		}
		for _, g := range e.Groups {
			inGroup[g]++
		}
		if e.Endpoint == "https://example.com/order" && e.Variants != 2 {
			t.Errorf("variants of /order: %d", e.Variants)
		}
	}
	if leads != r.Totals.Leads.Total() || onHosts != r.Totals.Endpoints {
		t.Errorf("%d leads and %d endpoints listed, totals %+v", leads, onHosts, r.Totals)
	}
	for _, g := range r.Groups {
		if g.Endpoints != inGroup[g.ID] {
			t.Errorf("group %s: %d endpoints, %d listed", g.ID, g.Endpoints, inGroup[g.ID])
		}
	}
	for id, want := range map[string]int{"admin": 2, "api": 1, "javascript": 1} {
		if inGroup[id] != want {
			t.Errorf("group %s: %d endpoints, want %d", id, inGroup[id], want)
		}
	}

	// A filter narrows the report too. A page that no tool listed has no tool.
	for name, tc := range map[string]struct {
		f         store.Filter
		endpoints int
	}{
		"host": {store.Filter{Host: "a.example.com"}, 1}, "domain": {store.Filter{Domain: "example.com"}, 10},
		"tool": {store.Filter{Tool: "katana"}, 8}, "javascript": {store.Filter{JavaScript: true}, 1}, "params": {store.Filter{Params: true}, 1},
	} {
		r := parseReport(t, write(t, s, j, Options{Formats: []string{"txt"}, Report: []string{"json"}, Filter: tc.f}))
		if r.Totals.Endpoints != tc.endpoints {
			t.Errorf("filter by %s: %d endpoints, want %d", name, r.Totals.Endpoints, tc.endpoints)
		}
		if !slices.ContainsFunc(r.Coverage, func(c string) bool { return strings.HasPrefix(c, "The report covers only a part of the run") }) {
			t.Errorf("filter by %s: the report does not say that it is partial: %q", name, r.Coverage)
		}
	}
}

func TestReportListsInternalDetails(t *testing.T) {
	s, j := dataset(t, model.JobCompleted, "https://example.com/a.js", "https://example.com/b.js", "https://staging.example.com/", "https://example.com/api/internal/users")
	billing := model.ContentMatch{Rule: "internal-host", Evidence: "http://billing.corp:8080/api", Line: 4, Count: 1}
	observe(t, s, j, "https://example.com/a.js", 200, billing, model.ContentMatch{Rule: "internal-ip", Evidence: "10.20.4.17", Line: 9, Count: 3},
		model.ContentMatch{Rule: "cloud-credential", Evidence: "AWS AKIA…ZAM2", Line: 1, Count: 1})
	observe(t, s, j, "https://example.com/b.js", 200, billing, model.ContentMatch{Rule: "named-test-host", Evidence: "Staging.example.com", Line: 2, Count: 1},
		model.ContentMatch{Rule: "named-test-host", Evidence: "dev.example.com", Line: 2, Count: 1}, model.ContentMatch{Rule: "internal-path", Evidence: "/private/x", Line: 5, Count: 1})
	observe(t, s, j, "https://staging.example.com/", 200, billing)

	dir := write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats})
	r := parseReport(t, dir)
	var got []string
	for _, k := range r.Internal {
		for _, v := range k.Values {
			line := fmt.Sprintf("%s %s known=%v pages=%d", k.ID, v.Value, v.Known, v.Pages)
			for _, on := range v.On {
				line += fmt.Sprintf(" %s:%d", on.URL, on.Line)
			}
			got = append(got, line)
		}
	}
	want := []string{
		"internal-hosts http://billing.corp:8080/api known=false pages=3 https://example.com/a.js:4 https://staging.example.com/:4",
		"private-addresses 10.20.4.17 known=false pages=1 https://example.com/a.js:9",
		"test-hosts dev.example.com known=false pages=1 https://example.com/b.js:2",
		"test-hosts staging.example.com known=true pages=1 https://example.com/b.js:2",
		"internal-paths /private/x known=false pages=1 https://example.com/b.js:5",
		"internal-paths https://example.com/api/internal known=true pages=0",
	}
	if !slices.Equal(got, want) || r.Totals.Internal != len(want) {
		t.Errorf("%d details:\n%s\nwant\n%s", r.Totals.Internal, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, e := range r.Endpoints {
		if e.Endpoint == "https://example.com/a.js" && !slices.Equal(e.Found, []report.Found{{Rule: "cloud-credential", Value: "AWS AKIA…ZAM2", Line: 1},
			{Rule: "internal-host", Value: billing.Evidence, Line: 4}, {Rule: "internal-ip", Value: "10.20.4.17", Line: 9}}) {
			t.Errorf("values found on a page: %+v", e.Found)
		}
	}
	for f, want := range map[string]string{
		"csv": "cloud-credential: AWS AKIA…ZAM2; internal-host: http://billing.corp:8080/api; internal-ip: 10.20.4.17",
		"md":  "| `http://billing.corp:8080/api` | `https://example.com/a.js` line 4 and 2 more pages | recorded only |",
	} {
		if !strings.Contains(read(t, dir, "report."+f), want) {
			t.Errorf("report.%s has no %s", f, want)
		}
	}
	// ORCA records these hosts. It does not list them as results.
	if urls := read(t, dir, "urls.txt"); strings.Contains(urls, "billing") || strings.Contains(urls, "dev.example.com") {
		t.Errorf("internal hosts became results:\n%s", urls)
	}
	// A report about one host cannot tell what the run contacted.
	dir = write(t, s, j, Options{Formats: []string{"txt"}, Report: []string{"md"}, Filter: store.Filter{Host: "example.com"}})
	if text := read(t, dir, "report.md"); !strings.Contains(text, "`dev.example.com`") || strings.Contains(text, "| recorded only |") {
		t.Error("a filtered report is wrong about internal hosts")
	}
}

func TestReportIsDeterministic(t *testing.T) {
	urls := []string{"https://example.com/admin/users?id=2", "https://example.com/admin/users?id=1", "https://example.com/item/7/edit", "https://example.com/item/8/edit",
		"https://api.example.org/graphql?next=/a", "https://api.example.org/graphql?next=/b", "https://example.com/reset?token=one", "https://example.com/reset?token=two"}
	var first map[string]string
	for range 3 {
		s, j := dataset(t, model.JobCompleted, urls...)
		observe(t, s, j, urls[0], 200, model.ContentMatch{Rule: "jwt", Evidence: "b", Line: 1, Count: 1}, model.ContentMatch{Rule: "jwt", Evidence: "a", Line: 1, Count: 1})
		dir := write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats})
		got := map[string]string{}
		for _, f := range report.Formats {
			got[f] = read(t, dir, "report."+f)
		}
		if first == nil {
			first = got
		}
		for f := range got {
			if got[f] != first[f] {
				t.Errorf("report.%s depends on the order of discovery", f)
			}
		}
		slices.Reverse(urls[1:])
	}
}

func TestReportHidesSecrets(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	s, j := dataset(t, model.JobCompleted, "https://u:hunter2@example.com/cb?token=s3cr3t-one", "https://example.com/reset/"+jwt, "https://example.com/open?"+jwt)
	dir := write(t, s, j, Options{Layout: "tree", Formats: []string{"txt"}, Report: report.Formats})
	for _, f := range report.Formats {
		text := read(t, dir, "report."+f)
		for _, secret := range []string{"hunter2", "s3cr3t-one", jwt, "eyJzdWIi"} {
			if strings.Contains(text, secret) {
				t.Errorf("report.%s shows %q", f, secret)
			}
		}
		if f != "csv" && !strings.Contains(text, "token=REDACTED") {
			t.Errorf("report.%s does not show the URL", f)
		}
	}
	dir = write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats, IncludeSecrets: true})
	for _, f := range []string{"html", "md", "json"} {
		if text := read(t, dir, "report."+f); !strings.Contains(text, "s3cr3t-one") || !strings.Contains(text, "in plain text") {
			t.Errorf("report.%s: explicit secrets are missing, or the report does not warn about them", f)
		}
	}
}

// Websites choose the URLs and part of the evidence. None of it may become
// markup, a script, a table column or a spreadsheet formula.
func TestReportEscapesHostileText(t *testing.T) {
	const evil = "`|</script><img src=x onerror=alert(1)>"
	s, j := dataset(t, model.JobCompleted,
		`https://example.com/admin/"><script>alert(1)</script>`,
		"https://example.com/graphql/`|[x](javascript:alert(1))",
		`https://example.com/order?=cmd|'/c'!A1&+1=2&@SUM(A1)=3&id=7`,
		`https://example.com/x?"onmouseover="alert(1)`,
	)
	observe(t, s, j, "https://example.com/page", 200, model.ContentMatch{Rule: "jwt", Evidence: evil, Line: 1, Count: 1})
	dir := write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats})

	page := read(t, dir, "report.html")
	if n := strings.Count(strings.ToLower(page), "<script"); n != 1 { // its own
		t.Errorf("%d script elements", n)
	}
	for _, bad := range []string{"<img src=x", `"onmouseover="`, `href="javascript:`} {
		if strings.Contains(page, bad) {
			t.Errorf("the page contains %s", bad)
		}
	}
	if !strings.Contains(html.UnescapeString(page), evil) {
		t.Error("the evidence is missing from the page")
	}

	for line := range strings.SplitSeq(read(t, dir, "report.md"), "\n") {
		if !strings.HasPrefix(line, "| [ ] |") {
			continue
		}
		if n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"); n != 5 {
			t.Errorf("a table row with %d separators: %s", n, line)
		}
	}

	rows, err := csv.NewReader(strings.NewReader(read(t, dir, "report.csv"))).ReadAll()
	if err != nil || len(rows) != 6 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	for _, row := range rows {
		for _, c := range row {
			if c != "" && strings.ContainsRune("=+-@", rune(c[0])) {
				t.Errorf("a spreadsheet reads %q as a formula", c)
			}
		}
	}
	parseReport(t, dir)
}

func TestReportOfEmptyRun(t *testing.T) {
	s, j := dataset(t, model.JobFailed)
	dir := write(t, s, j, Options{Formats: []string{"txt"}, Report: report.Formats})
	if r := parseReport(t, dir); r.Totals != (report.Totals{}) || r.Endpoints == nil || len(r.Internal) == 0 {
		t.Errorf("%+v", r)
	}
	for _, f := range []string{"html", "md"} {
		if !strings.Contains(read(t, dir, "report."+f), "No pattern matched.") {
			t.Errorf("report.%s says nothing", f)
		}
	}
}
