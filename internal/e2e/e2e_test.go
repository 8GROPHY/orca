// Package e2e runs the real tools against a controlled local site.
//
// It needs katana, gospider and urlfinder on PATH and permission to listen on
// ports 80 and 443 of a loopback address. Enable it with ORCA_E2E=1.
package e2e

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/8GROPHY/orca/internal/cli"
)

const (
	loopback     = "127.77.0.1"
	deadLoopback = "127.77.0.2" // nothing listens here
)

// leakedKey has the format of an AWS key ID. It is made up.
const leakedKey = "AKIA" + "Q3EGR7XTKB5WZAM2"

type site struct {
	mu   sync.Mutex
	hits map[string]int // host+path of every request that arrived
	app  spa
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits[r.Host+r.URL.Path]++
	s.mu.Unlock()
	if r.Host == "spa.test" {
		s.app.ServeHTTP(w, r)
		return
	}
	html := func(body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>%s</body></html>", body)
	}
	switch r.Host + r.URL.Path {
	case "example.test/":
		html(`<a href="/login">l</a> <a href="/search?q=a&page=2">s</a> <a href="/private/keys">p</a>
			<a href="/cb?access_token=SUPERSECRET&state=1">cb</a> <a href="/go">redirect</a> <a href="/buttons">b</a>
			<a href="https://api.example.test/v1/users?id=7">api</a> <a href="https://admin.example.test/dashboard">adm</a>
			<a href="https://out.test/offsite">out</a> <a href="https://shop.other.test/cart">shop</a>
			<script src="/static/app.js"></script> <script src="https://cdn.test/lib.js"></script>`)
	case "example.test/go":
		http.Redirect(w, r, "https://out.test/stolen", http.StatusFound)
	case "example.test/static/app.js":
		w.Header().Set("Content-Type", "application/javascript")
		io.WriteString(w, `fetch("/api/v2/profile");var u="https://api.example.test/v1/accounts";`+"\nvar key=\""+leakedKey+"\",billing=\"http://billing.corp:8080/api\",dev=\"dev-api.example.test\";")
	case "example.test/buttons": // Katana presses these
		html(`<button hx-post="/account/close">x</button> <button hx-put="settings/reset">y</button>`)
	case "example.test/robots.txt":
		io.WriteString(w, "User-agent: *\nDisallow: /from-robots\n")
	case "api.example.test/":
		html(`<a href="/v1/orders">o</a>`)
	case "api.example.test/v1/users": // linked from example.test only
		html(`<a href="/v1/deep">d</a> <a href="https://out.test/from-users">o</a>`)
	case "example.test/login", "example.test/search", "example.test/cb", "example.test/from-robots", "example.test/api/v2/profile",
		"api.example.test/v1/deep", "api.example.test/v1/orders", "api.example.test/v1/accounts", "shop.other.test/", "shop.other.test/cart":
		html("ok")
	default:
		http.NotFound(w, r)
	}
}

func startSite(t *testing.T) *site {
	t.Helper()
	s := &site{hits: map[string]int{}}
	for _, port := range []string{"80", "443"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(loopback, port))
		if err != nil {
			t.Skipf("cannot listen on port %s: %v", port, err)
		}
		srv := httptest.NewUnstartedServer(s)
		srv.Listener.Close()
		srv.Listener = ln
		srv.TLS = &tls.Config{}
		if port == "443" {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		t.Cleanup(srv.Close)
	}
	return s
}

// startArchive stands in for the Wayback Machine as URLFinder's HTTP proxy.
func startArchive(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect && r.URL.Host == "web.archive.org" && strings.Contains(r.URL.RawQuery, "example.test") {
			io.WriteString(w, "https://example.test/login\nhttp://example.test/old/report.php?id=1\nhttps://example.test/private/old\n")
			return
		}
		http.Error(w, "offline", http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HTTP_PROXY", srv.URL)
	t.Setenv("HTTPS_PROXY", srv.URL)
	t.Setenv("http_proxy", srv.URL)
	t.Setenv("https_proxy", srv.URL)
}

func orca(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Main(args, strings.NewReader(stdin), &out, &errOut)
	t.Logf("orca %s -> %d\n%s%s", strings.Join(args, " "), code, errOut.String(), out.String())
	return code, out.String()
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// workspace starts the site and the archive, and returns a function that runs
// ORCA with its own database and results directory. Extra lines are added to its
// configuration.
func workspace(t *testing.T, extra ...string) (*site, func(stdin string, args ...string) (int, string)) {
	t.Helper()
	if os.Getenv("ORCA_E2E") == "" {
		t.Skip("set ORCA_E2E=1 to run")
	}
	s := startSite(t)
	startArchive(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "orca.yaml")
	var resolve strings.Builder
	for _, h := range []string{"example.test", "api.example.test", "admin.example.test", "out.test", "cdn.test", "shop.other.test",
		"billing.corp", "dev-api.example.test", "spa.test"} {
		fmt.Fprintf(&resolve, "  %s: %s\n", h, loopback)
	}
	fmt.Fprintf(&resolve, "  dead.example.test: %s\n  inside.example.test: 10.0.0.1\n", deadLoopback)
	if err := os.WriteFile(conf, []byte("data_dir: "+dir+"/data\noutput: {dir: "+dir+"/results}\nresolve:\n"+resolve.String()+
		"profiles:\n  e2e: {rate_per_host: 200, rate_total: 500, timeout: 40s, retries: 0, expand_hosts: 5}\n"+strings.Join(extra, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, func(stdin string, args ...string) (int, string) {
		return orca(t, stdin, append([]string{"--config", conf}, args...)...)
	}
}

func TestSubdomainList(t *testing.T) {
	s, run := workspace(t)
	// The addresses are listed too, because the test site is on loopback.
	list := strings.Join([]string{"example.test", "API.example.test", "shop.other.test", "api.example.test", "dead.example.test",
		"inside.example.test", loopback, deadLoopback}, "\n")
	code, out := run(list, "--json", "recon", "--input", "-", "--tools", "katana,gospider", "--profile", "e2e", "--tree")
	if code != 3 { // one host does not answer
		t.Fatalf("exit code %d, want 3 (partially completed)", code)
	}
	var rep struct {
		Output string
		Hosts  map[string]int `json:"host_status"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"crawled": 4, "no_answer": 2, "no_address": 1}; !maps.Equal(rep.Hosts, want) {
		t.Errorf("hosts %v, want %v\n%s", rep.Hosts, want, read(t, rep.Output, "hosts.txt"))
	}
	for p, want := range map[string]string{
		"example.test/example.test":     "https://example.test/login",
		"example.test/api.example.test": "https://api.example.test/v1/deep", // reached through a link on example.test
		"other.test/shop.other.test":    "https://shop.other.test/cart",
	} {
		if !strings.Contains(read(t, rep.Output, p, "urls.txt"), want+"\n") {
			t.Errorf("%s has no %s", p, want)
		}
	}
	// A linked subdomain that is not on the list is recorded, never requested.
	if !strings.Contains(read(t, rep.Output, "out-of-scope.txt"), "https://admin.example.test/dashboard\n") {
		t.Error("the unlisted subdomain was not recorded")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.hits {
		host, _, _ := strings.Cut(h, "/")
		if !slices.Contains([]string{"example.test", "api.example.test", "shop.other.test", loopback}, host) {
			t.Errorf("a host that is not on the list was requested: %s", h)
		}
	}
}

// checkReport checks the leads that the real crawlers' traffic must give.
func checkReport(t *testing.T, dir string) {
	t.Helper()
	var r struct {
		Groups []struct {
			ID        string
			Endpoints int
		}
		Rules []struct {
			ID    string
			Leads []struct{ Priority, Target, Evidence string }
		}
		Internal []struct {
			Values []struct {
				Value string
				Known bool `json:"in_results"`
			}
		} `json:"internal_details"`
	}
	if err := json.Unmarshal([]byte(read(t, dir, "report.json")), &r); err != nil {
		t.Fatal(err)
	}
	leads := map[string]string{}
	for _, x := range r.Rules {
		for _, l := range x.Leads {
			leads[x.ID] += l.Priority + " " + l.Target + " " + l.Evidence + "\n"
		}
	}
	for rule, want := range map[string]string{
		"cloud-credential": "high https://example.test/static/app.js AWS AKIA…ZAM2\n", // read from the response
		"secret-in-url":    "high https://example.test/cb?access_token=REDACTED&state=1 access_token\n",
	} {
		if leads[rule] != want {
			t.Errorf("leads of %s: %q, want %q", rule, leads[rule], want)
		}
	}
	details := map[string]bool{}
	for _, k := range r.Internal {
		for _, v := range k.Values {
			details[v.Value] = v.Known
		}
	}
	for _, value := range []string{"http://billing.corp:8080/api", "dev-api.example.test"} {
		if known, listed := details[value]; !listed || known {
			t.Errorf("%s: listed %v, in the results %v", value, listed, known)
		}
	}
	for _, g := range r.Groups {
		if (g.ID == "authentication" || g.ID == "api" || g.ID == "javascript") && g.Endpoints == 0 {
			t.Errorf("no endpoint in the group %s", g.ID)
		}
	}
	for _, f := range []string{"report.html", "report.md", "report.csv"} {
		if !strings.Contains(read(t, dir, f), "https://example.test/static/app.js") {
			t.Errorf("%s misses the lead", f)
		}
	}
}

func TestRealTools(t *testing.T) {
	s, run := workspace(t)
	if c, _ := run("", "program", "create", "acme"); c != 0 {
		t.Fatal("program create failed")
	}
	if c, _ := run("example.test\n*.example.test\nshop.other.test\n"+loopback+"\n!https://example.test/private\n!admin.example.test\n",
		"scope", "add", "--program", "acme", "--file", "-"); c != 0 {
		t.Fatal("scope add failed")
	}
	code, out := run("example.test\nhttps://shop.other.test/\nhttps://out.test/\n", "--json", "recon", "--program", "acme",
		"--input", "-", "--profile", "e2e", "--tree", "--format", "txt,jsonl", "--report-format", "html,md,json,csv")
	// No archive answers for other.test, which must not pass for a clean result.
	if code != 3 {
		t.Fatalf("recon exit code %d, want 3 (partially completed)", code)
	}
	var rep struct{ Run, Output string }
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}

	if _, status := run("", "jobs", "status", rep.Run); !strings.Contains(status, "no archive answered") ||
		!strings.Contains(status, "answered HTTP 502") {
		t.Error("the archive failure is not shown in jobs status")
	}

	// Scenario 3: nothing out of scope received a single request.
	s.mu.Lock()
	for h := range s.hits {
		if strings.HasPrefix(h, "out.test") || strings.HasPrefix(h, "cdn.test") || strings.HasPrefix(h, "admin.example.test") ||
			strings.HasPrefix(h, "billing.corp") || strings.HasPrefix(h, "dev-api.example.test") ||
			strings.HasPrefix(h, "example.test/private") {
			t.Errorf("out-of-scope request reached the site: %s", h)
		}
		if h == "example.test/account/close" || h == "example.test/settings/reset" {
			t.Errorf("a button was pressed: %s", h)
		}
	}
	for _, h := range []string{"example.test/robots.txt", "api.example.test/v1/orders", "api.example.test/v1/users", "api.example.test/v1/deep", "example.test/buttons"} {
		if s.hits[h] == 0 {
			t.Errorf("%s was never requested", h)
		}
	}
	s.mu.Unlock()

	// Scenario 1 and 6: grouping and all three levels.
	for _, p := range []string{"_all", "example.test/_all", "example.test/example.test", "example.test/api.example.test", "other.test/shop.other.test"} {
		if read(t, rep.Output, p, "urls.txt") == "" || read(t, rep.Output, p, "urls.tree.txt") == "" {
			t.Errorf("%s is empty", p)
		}
	}
	// Scenario 2: one record for a URL found by all three tools.
	n, records := 0, 0
	for line := range strings.Lines(read(t, rep.Output, "_all", "urls.jsonl")) {
		var r struct {
			URL      string
			Sources  []string
			Observed []struct{ Status int }
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		records++
		if r.URL == "https://example.test/login" {
			n++
			if !slices.Equal(r.Sources, []string{"gospider", "katana", "urlfinder"}) || len(r.Observed) == 0 || r.Observed[0].Status != 200 {
				t.Errorf("login record: %+v", r)
			}
		}
	}
	if n != 1 {
		t.Errorf("login appears %d times", n)
	}
	checkReport(t, rep.Output)

	// The same run as .json files only.
	code, out = run("", "results", "export", "--run", rep.Run, "--format", "json", "--output-dir", t.TempDir())
	if code != 0 {
		t.Fatalf("export exit code %d", code)
	}
	var array []struct{ URL string }
	if err := json.Unmarshal([]byte(read(t, strings.TrimSpace(out), "urls.json")), &array); err != nil || len(array) != records || records == 0 {
		t.Errorf("urls.json has %d records, urls.jsonl %d: %v", len(array), records, err)
	}
	if txt, _ := filepath.Glob(filepath.Join(strings.TrimSpace(out), "*.txt")); len(txt) > 0 {
		t.Errorf("--format json wrote %q", txt)
	}
	all := read(t, rep.Output, "_all", "urls.txt")
	for _, want := range []string{"http://example.test/old/report.php?id=1", "https://api.example.test/v1/users?id=7", "https://example.test/from-robots",
		"https://example.test/account/close", "https://example.test/settings/reset",
		"https://example.test/cb?access_token=REDACTED&state=1", "https://example.test/static/app.js"} {
		if !strings.Contains(all, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	t.Logf("urls:\n%s\ntree:\n%s\noos:\n%s", all, read(t, rep.Output, "_all", "urls.tree.txt"), read(t, rep.Output, "out-of-scope.jsonl"))
	if err := filepath.WalkDir(rep.Output, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			for _, secret := range []string{"SUPERSECRET", leakedKey} {
				if strings.Contains(read(t, p), secret) {
					t.Errorf("%s leaked into %s", secret, p)
				}
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
