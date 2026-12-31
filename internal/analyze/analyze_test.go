package analyze

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func record(t testing.TB, raw string) model.URLRecord {
	t.Helper()
	u, err := urlx.Parse(raw)
	if err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return model.URLRecord{URL: u, RegisteredDomain: urlx.RegisteredDomain(u.Host), Provenance: []model.Provenance{{Tool: "katana", Original: raw}}}
}

// rules lists what matches a URL, such as "admin".
func rules(r model.URLRecord) string {
	_, hits := Path(r.URL, r.RegisteredDomain)
	var out []string
	for _, h := range append(hits, Query(r)...) {
		out = append(out, h.Rule.ID)
	}
	return strings.Join(out, " ")
}

var urlCases = []struct{ url, groups, rules string }{
	{"https://example.com/", "other", ""},
	{"https://example.com/login", "authentication", ""},
	{"https://example.com/userLogin.php", "authentication", ""},
	{"https://example.com/account/reset-password?token=abc", "authentication accounts", "secret-in-url"},
	{"https://example.com/sign-in", "authentication", ""},
	{"https://example.com/design-inspiration", "other", ""},
	{"https://example.com/blogindex.html", "other", ""},
	{"https://example.com/the-rest-of-us/v-neck", "other", ""},
	{"https://example.com/oauth2/authorize?redirect_uri=https%3A%2F%2Fapp.example.com%2F&state=1", "authentication", "redirect-param resource-param"},
	{"https://admin.example.com/users", "admin accounts", "admin"},
	{"https://example.com/wp-admin/admin-ajax.php", "admin", "admin"},
	{"https://example.com/administrative-law", "other", ""},
	{"https://example.com/dashboard/settings", "management", ""},
	{"https://example.com/actuator/env", "management", "debug"},
	{"https://grafana.example.com/d/1", "management", "operations-tool"},
	{"https://example.com/api/v1/users/42", "api accounts", "object-id"},
	{"https://api.example.com/health", "api", ""},
	{"wss://example.com/live", "api", ""},
	{"https://example.com/graphql", "api", "graphql"},
	{"https://example.com/swagger-ui/index.html", "api", "api-docs"},
	{"https://example.com/orders?id=7", "payments", "object-id"},
	{"https://example.com/download?file=report.pdf", "files", "resource-param"},
	{"https://example.com/upload.php", "files", "upload"},
	{"https://example.com/wp-content/uploads/2024/a.png", "static", ""},
	{"https://example.com/admin/app.js", "javascript", ""},
	{"https://example.com/static/app.js.map", "sensitive", "source-map"},
	{"https://example.com/.env", "sensitive", "secret-file"},
	{"https://example.com/.env.production", "sensitive", "secret-file"},
	{"https://example.com/.git/HEAD", "sensitive", "repository"},
	{"https://example.com/.gitignore", "other", ""},
	{"https://example.com/old/db.sql.gz", "files sensitive", "backup"},
	{"https://example.com/index.php.bak", "sensitive", "backup"},
	{"https://example.com/backup-2024.zip", "files sensitive", "backup"},
	{"https://example.com/config/app-config.json", "management sensitive", "config-file"},
	{"https://example.com/logs/error.log", "sensitive", "log-file"},
	{"https://example.com/api/internal/health", "api", "internal-area"},
	{"https://example.com/private/", "other", "internal-area"},
	{"https://example.com/privateer/international", "other", ""},
	{"https://staging.example.com/", "other", "test-host"},
	{"https://example.com/staging-guide", "other", ""},
	{"https://example.com/go?next=/home", "other", "redirect-param"},
	{"https://example.com/view?page=2&q=test", "other", ""},
	{"https://example.com/run?cmd=ls", "other", "command-param"},
	{"https://example.com/?debug=1", "other", "switch-param"},
	{"https://example.com/cb#access_token=abc", "other", "secret-in-url"},
	{"https://bob:hunter2@example.com/", "other", "secret-in-url"},
	{"https://example.com:8443/x@y", "other", ""},
	{"https://example.com/form?token={token}", "other", ""},
	// The registered domain says nothing about an endpoint.
	{"https://admin-login.com/about", "other", ""},
	{"https://api-payments.com/about", "other", ""},
	{"https://jenkins/job", "management", "operations-tool"},
	{"https://192.0.2.7/ADMIN/", "admin", "admin"},
}

func TestURLs(t *testing.T) {
	for _, c := range urlCases {
		r := record(t, c.url)
		set, _ := Path(r.URL, r.RegisteredDomain)
		if got := strings.Join(set.IDs(), " "); got != c.groups {
			t.Errorf("%s is in %q, want %q", c.url, got, c.groups)
		}
		if got := rules(r); got != c.rules {
			t.Errorf("%s matches %q, want %q", c.url, got, c.rules)
		}
	}
}

func TestLeadTargets(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com/shop/super-admin-tools/users?x=1": "https://example.com/shop/super-admin-tools",
		"https://admin.example.com/users":                      "https://admin.example.com/",
		"https://example.com/.git/HEAD":                        "https://example.com/.git",
		"https://example.com:8443/wp-admin/admin.php":          "https://example.com:8443/wp-admin",
		"https://example.com/ünï/Admin/x":                      "https://example.com/ünï/Admin",
		"https://example.com/admin":                            "https://example.com/admin",
	} {
		r := record(t, raw)
		if _, hits := Path(r.URL, r.RegisteredDomain); len(hits) != 1 || hits[0].Target != want {
			t.Errorf("%s: %+v, want %s", raw, hits, want)
		}
	}
	a, b := Query(record(t, "https://example.com/x/12?id=1")), Query(record(t, "https://example.com/x/99?id=2"))
	if len(a) != 1 || len(b) != 1 || a[0].Key != b[0].Key || a[0].Evidence != "id" {
		t.Errorf("numbered objects are not grouped: %+v %+v", a, b)
	}
}

// Every credential that the rules point at must be hidden when it is shown.
func TestDisplayHidesSecrets(t *testing.T) {
	const secret = "S3CR3Tvalue"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + strings.Repeat("ab1-", 8)
	for _, raw := range []string{
		"https://example.com/?access_token=" + secret, "https://example.com/?reset_token=" + secret, "https://example.com/?api_key=" + secret,
		"https://example.com/?apikey=" + secret, "https://example.com/?client-secret=" + secret, "https://example.com/?pwd=" + secret,
		"https://example.com/?session_id=" + secret, "https://example.com/?PHPSESSID=" + secret, "https://example.com/?jwt=" + secret,
		"https://example.com/?X-Amz-Signature=" + secret, "https://example.com/?X-Amz-Security-Token=" + secret,
		"https://example.com/#id_token=" + secret, "https://user:" + secret + "@example.com/",
	} {
		if rules(record(t, raw)) != "secret-in-url" {
			t.Errorf("%s matches %q", raw, rules(record(t, raw)))
		}
		if strings.Contains(Display(raw), secret) {
			t.Errorf("shown in full: %s", Display(raw))
		}
	}
	for _, v := range []string{jwt, "AKIA" + "QYLPMN5HHHFPZAM2", "ghp_" + strings.Repeat("a1B2", 9)} {
		if got := Display("https://example.com/reset/" + v + "/x?k=" + v); strings.Contains(got, v[8:]) {
			t.Errorf("shown in full: %s", got)
		}
	}
}

// Test credentials are put together at run time, so that no scanner takes this
// file for a leak.
var contentCases = []struct{ name, body, want string }{
	{"private key", "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA", 5), "private-key"},
	{"private key in a script", `k="-----BEGIN PRIVATE KEY-----\n` + strings.Repeat("MIIEowIBAAKCAQEA", 5), "private-key"},
	{"script that handles keys", `if(s.indexOf("-----BEGIN RSA PRIVATE KEY-----")>=0){parse(s)}`, ""},
	{"AWS", `accessKeyId:"AKIA` + `QYLPMN5HHHFPZAM2"`, "service-token"},
	{"AWS example", `accessKeyId:"AKIA` + `IOSFODNN7EXAMPLE"`, ""},
	{"GitHub", "token ghp_" + "x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0Sa2Qe4", "service-token"},
	{"Stripe", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", "service-token"},
	{"Slack webhook", "https://hooks.slack.com/services/" + "T02ABCDEF/B02ABCDEF/x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3", "chat-webhook"},
	{"Google", `key:"AIza` + `SyD4x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0S"`, "google-key"},
	{"JWT", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P", "jwt"},
	{"database address", "postgres://app:" + "x7Kq2mZ9@db.example.com:5432/app", "connection-string"},
	{"placeholder address", "postgres://user:password@localhost/db", ""},
	{"mail address after a URL", `<a href="https://example.com/">x</a> mail:me@example.com`, ""},
	{".env", "APP_ENV=production\nAPP_KEY=base64:x7Kq2mZ9pLw4\nDB_HOST=db\n", "env-secret"},
	{".env template", "APP_KEY=\nDB_PASSWORD=your_password_here\nDEBUG=0\n", ""},
	{"assigned", `apiKey:"x7Kq2mZ9pLw4Rt6Yv1Nb"`, "assigned-secret"},
	{"JSON", `{"client_secret": "x7Kq2mZ9pLw4Rt6Yv1Nb"}`, "assigned-secret"},
	{"translated label", `{password:"forgot-password-link",secret:"SECRET_KEY_FIELD"}`, ""},
	{"traceback", "<pre>Traceback (most recent call last)\n File", "error-details"},
	{"SQL error", "SQLSTATE[42000]: Syntax error", "error-details"},
	{"listing", "<html><TITLE>Index of /backup</TITLE>", "directory-listing"},
	{"private addresses", `host:"10.20.30.40", other:"192.168.1.5"`, "internal-ip internal-ip"},
	{"private URL", `fetch("http://10.20.30.40:8080/api/v1")`, "internal-ip"},
	{"cloud metadata", "curl http://169.254.169.254/latest/", "internal-ip"},
	{"network", "allow 10.20.0.0/16", "internal-ip"},
	{"not a private address", "v10.300.2.1 and 110.1.2.3 and 172.15.0.1 and 10.0.0.0 and 192.168.1.1 and 10.0.0.0/8 and 10.1.2.3.4 and M10.4.5.3", ""},
	{"internal URL", `url="https://billing.corp/api"`, "internal-host"},
	{"internal name", `{"db":"db01.prod.internal","cache":'redis.corp'}`, "internal-host internal-host"},
	{"internal name in a setting", "DB_HOST=db.internal\nport=1", "internal-host"},
	{"Kubernetes service", `"orders.shop.svc.cluster.local:8080"`, "internal-host"},
	{"developer's computer", `api:"http://localhost:3000/api"`, "internal-host"},
	{"names in scripts", `this.state.local=e.private;t("settings.internal");a?b.local:80;x.localStorage;s.language;n.corp;http://localhost/`, ""},
	{"test host", `api="https://staging-api.example.com/v1",b="qa2.shop.example.com"`, "named-test-host named-test-host"},
	{"other hosts", `"https://sandbox.paypal.com/","https://www.example.com/","api.example.com","latest.example.com"`, ""},
	{"internal path", "get(`/api/internal/users/${id}`);get('/_internal/health');x=\"https://api.example.com/private/keys\"", "internal-path internal-path internal-path"},
	{"not an internal path", `require("../internal/x");"/static/private/app.js";"https://github.com/private/x";"/privateer"`, ""},
	{"server path", "in /var/www/shop/index.php on line 3, file:///home/deploy/app/x.py", "server-path server-path"},
	{"Windows path", `at C:\inetpub\wwwroot\shop\x.aspx:12 "D:\\build\\agent\\x.cs"`, "server-path server-path"},
	{"not a server path", `<a href="https://example.com/opt/in"> "/home" "/users/x/y.php" "A:\\n"`, ""},
	{"cloud account", `"arn:aws:sns:eu-west-1:` + `404040505060:orders" x@acme-prod.iam.gserviceaccount.com`, "cloud-resource cloud-resource"},
	{"documentation account", `"arn:aws:iam::123456789012:role/x"`, ""},
	{"storage", "https://acme-assets.s3.eu-west-1.amazonaws.com/a.png", "cloud-storage"},
	{"ordinary page", "<html><body><form><input type=password name=password></form></body></html>", ""},
}

func TestContent(t *testing.T) {
	for _, c := range contentCases {
		state, matches := Content("www.example.com", []byte(c.body), "text/html", "", false)
		var got []string
		for _, m := range matches {
			got = append(got, m.Rule)
			if Find(m.Rule).secret && len(m.Evidence) > 60 {
				t.Errorf("%s: evidence is too long: %s", c.name, m.Evidence)
			}
		}
		if strings.Join(got, " ") != c.want || state != model.ContentRead {
			t.Errorf("%s: %+v (state %d), want %q", c.name, matches, state, c.want)
		}
	}
}

func TestContentEvidence(t *testing.T) {
	key := "AKIA" + "QYLPMN5HHHFPZAM2"
	_, got := Content("example.com", []byte("a\nb\n"+key+" "+key+"\npostgres://app:"+"x7Kq2mZ9@db.example.com/"), "", "", false)
	want := []model.ContentMatch{{Rule: "service-token", Evidence: "AKIA…ZAM2", Line: 3, Count: 2},
		{Rule: "connection-string", Evidence: "postgres://REDACTED@db.example.com", Line: 4, Count: 1}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	var many strings.Builder
	for i := range 50 {
		fmt.Fprintf(&many, "ORA-%05d: ", i)
	}
	if _, got := Content("example.com", []byte(many.String()), "", "", false); len(got) != maxPerRule {
		t.Errorf("one page reports %d matches of a rule", len(got))
	}
}

func TestContentEncodings(t *testing.T) {
	body := []byte("SQLSTATE[42000]" + strings.Repeat(" filler", 1000))
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(body)
	w.Close()
	for _, c := range []struct {
		name, kind, encoding string
		body                 []byte
		truncated            bool
		state                model.ContentState
		matches              int
	}{
		{"gzip", "text/html", "gzip", z.Bytes(), false, model.ContentRead, 1},
		{"cut gzip", "text/html", "gzip", z.Bytes()[:z.Len()-12], true, model.ContentPartial, 1},
		{"brotli", "text/html", "br", body, false, model.ContentUnreadable, 0},
		{"broken gzip", "text/html", "gzip", body, false, model.ContentUnreadable, 0},
		{"image", "image/png", "", body, false, model.ContentMedia, 0},
		{"SVG", "image/svg+xml", "", body, false, model.ContentRead, 1},
		{"binary", "application/octet-stream", "", append([]byte{'M', 'Z', 0}, body...), false, model.ContentMedia, 0},
		{"dump sent as binary", "application/octet-stream", "", body, false, model.ContentRead, 1},
		{"empty", "", "gzip", nil, false, model.ContentRead, 0},
	} {
		state, matches := Content("example.com", c.body, c.kind, c.encoding, c.truncated)
		if state != c.state || len(matches) != c.matches {
			t.Errorf("%s: state %d with %d matches, want %d with %d", c.name, state, len(matches), c.state, c.matches)
		}
	}
}

// The report promises that its grep commands find the same URLs and content.
func TestGrepFindsTheSame(t *testing.T) {
	if out, err := exec.Command("grep", "--version").Output(); err != nil || !bytes.Contains(out, []byte("GNU")) {
		t.Skip("needs GNU grep")
	}
	grep := func(command, dir string) string {
		// Not with -c: on Windows, sh turns \\ in its arguments into \.
		cmd := exec.Command("sh")
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(command)
		out, err := cmd.Output()
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 1 {
			t.Fatalf("%s\n%s", command, ee.Stderr)
		}
		return string(out)
	}
	dir := t.TempDir()
	var urls strings.Builder
	var records []model.URLRecord
	for _, c := range urlCases {
		// grep cannot know the registered domain.
		if !strings.Contains(c.url, "admin-login.com") && !strings.Contains(c.url, "api-payments.com") {
			urls.WriteString(c.url + "\n")
			records = append(records, record(t, c.url))
		}
	}
	pages := filepath.Join(dir, "saved-pages")
	if err := os.WriteFile(filepath.Join(dir, "urls.txt"), []byte(urls.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pages, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, c := range contentCases {
		if err := os.WriteFile(filepath.Join(pages, fmt.Sprintf("%02d", i)), []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range Rules {
		if r.Where == InStatus {
			continue
		}
		found := grep(r.Grep(), dir)
		if r.Where == InContent {
			for i, c := range contentCases {
				name := fmt.Sprintf("saved-pages/%02d:", i)
				// grep may find more, because ORCA drops placeholders.
				if strings.Contains(c.want, r.ID) && !strings.Contains(found, name) {
					t.Errorf("grep does not find %s in %q", r.ID, c.name)
				}
			}
			continue
		}
		for _, rec := range records {
			raw := rec.Provenance[0].Original
			want := slices.Contains(strings.Fields(rules(rec)), r.ID)
			if r.area && (rec.URL.IsJavaScript() || staticExtensions[rec.URL.Extension()]) {
				continue
			}
			if got := strings.Contains("\n"+found, "\n"+raw+"\n"); got != want {
				t.Errorf("%s: ORCA says %v and grep says %v for %s", r.ID, want, got, raw)
			}
		}
	}
	for _, g := range Groups {
		if g.Pattern != "" {
			grep(g.Grep(), dir)
		}
	}
}

func TestRulesAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] || r.Title == "" || r.Why == "" || r.Check == "" || r.Priority == None {
			t.Errorf("rule %+v", r)
		}
		seen[r.ID] = true
		if r.Where == InContent && len(r.hints) == 0 && !r.ownDomain {
			t.Errorf("%s has no hints", r.ID)
		}
		for _, h := range r.hints {
			if !r.caseSensitive && h != strings.ToLower(h) {
				t.Errorf("%s: hint %q can never match", r.ID, h)
			}
		}
	}
	for i, id := range map[int]string{groupManagement: "management", groupSensitive: "sensitive", groupScript: "javascript", groupStatic: "static", groupOther: "other"} {
		if Groups[i].ID != id {
			t.Errorf("group %d is %s, want %s", i, Groups[i].ID, id)
		}
	}
}

func BenchmarkURL(b *testing.B) {
	var rs []model.URLRecord
	for _, c := range urlCases {
		rs = append(rs, record(b, c.url))
	}
	for i := 0; b.Loop(); i++ {
		r := rs[i%len(rs)]
		Path(r.URL, r.RegisteredDomain)
		Query(r)
	}
}

func BenchmarkContent(b *testing.B) {
	line := `function a(b){var c=b.getElementById("password");return{token:d.t,key:"label",path:"/api/v1/users",version:"10.2.1"}};e@media{color:red}` + "\n"
	body := []byte(strings.Repeat(line, 1<<20/len(line)))
	if name := os.Getenv("ORCA_BENCH_FILE"); name != "" {
		var err error
		if body, err = os.ReadFile(name); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		Content("example.com", body, "application/javascript", "", false)
	}
}

// The values are listed without the text around them.
func TestInternalDetails(t *testing.T) {
	body := `{"a":"https://billing.corp:8443/api?key=1","b":"postgres://app:x7Kq2mZ9@db.acme.corp:5432/shop","c":"http://10.20.4.17/x"} ` +
		`"https://DEV.example.com/login" "/api/internal/users/7?x=1" (/srv/shop/reports.py)`
	_, matches := Content("example.com", []byte(body), "", "", false)
	var got []string
	for _, m := range matches {
		if Find(m.Rule).Kind != "" {
			got = append(got, m.Evidence)
		}
	}
	want := []string{"/api/internal/users/7", "https://billing.corp:8443/api", "db.acme.corp:5432/shop", "http://10.20.4.17/x", "DEV.example.com", "/srv/shop/reports.py"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for value, want := range map[string]string{"https://billing.corp:8443/api": "billing.corp", "DEV.example.com": "dev.example.com", "10.1.2.3:80/x": "10.1.2.3", "/internal/x": ""} {
		if got := HostOf(value); got != want {
			t.Errorf("host of %s: %q", value, got)
		}
	}
	for _, r := range Rules {
		if r.Kind != "" && !slices.ContainsFunc(Kinds, func(k Kind) bool { return k.ID == r.Kind }) {
			t.Errorf("%s has the unknown kind %q", r.ID, r.Kind)
		}
	}
	for _, k := range Kinds {
		if !slices.ContainsFunc(Rules, func(r *Rule) bool { return r.Kind == k.ID }) {
			t.Errorf("no rule finds %s", k.ID)
		}
	}
}
