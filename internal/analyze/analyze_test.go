package analyze

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
	{"https://example.com/.gitignore", "sensitive", "developer-file"},
	{"https://example.com/.github", "other", ""},
	{"https://example.com/.aws/credentials", "sensitive", "secret-file"},
	{"https://example.com/config/secrets.yml", "management sensitive", "secret-file"},
	{"https://example.com/js/firebase-adminsdk-x1.json", "sensitive", "secret-file"},
	{"https://example.com/infra/terraform.tfstate", "sensitive", "secret-file"},
	{"https://example.com/.ssh/authorized_keys", "sensitive", "secret-file"},
	{"https://example.com/trade-secrets", "other", ""},
	{"https://example.com/public.zip", "files sensitive", "backup"},
	{"https://example.com/index.php1", "sensitive", "backup"},
	{"https://example.com/downloads/app-setup.exe", "files", ""},
	{"https://example.com/config/appsettings.Production.json", "management sensitive", "config-file"},
	{"https://example.com/telescope/requests", "management", "debug"},
	{"https://example.com/_ignition/health-check", "management", "debug"},
	{"https://example.com/shop/telescope/", "other", ""},
	{"https://example.com/index.php5", "other", ""},
	{"https://example.com/tags/kubernetes/", "other", ""},
	{"https://example.com/assets/client-3f9a.json", "other", ""},
	{"https://example.com/manager/html", "admin management", "admin"},
	{"https://example.com/_cat/indices", "management", "operations-tool"},
	{"https://example.com/shop.postman_collection.json", "api", "api-docs"},
	{"https://example.com/files/customers-2025.csv", "accounts files sensitive", "personal-file"},
	{"https://example.com/export/q3.xlsx", "files sensitive", "personal-file"},
	{"https://example.com/users.html", "accounts", ""},
	{"https://example.com/package.json", "sensitive", "developer-file"},
	{"https://example.com/cgi-bin/status.sh", "other", "old-interface"},
	{"https://example.com/xmlrpc.php", "other", "old-interface"},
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
	{"https://example.com/?user_role=2", "other", "switch-param"},
	{"https://example.com/list?order_by=name&page=2", "other", "query-param"},
	{"https://example.com/list?filter[name]=x", "other", "query-param"},
	{"https://example.com/oops?msg=Not+found", "other", "text-param"},
	{"https://example.com/?page=about.html", "other", "resource-param"},
	{"https://example.com/?host=db1", "other", "resource-param"},
	{"https://example.com/join?email=bob%40example.net", "other", "personal-param"},
	{"https://example.com/join?email=", "other", ""},
	{"https://example.com/sms?phone=%2B201001234567", "other", "personal-param"},
	{"https://example.com/book?order=1041", "other", "object-id"},
	{"https://example.com/list?order=asc", "other", ""},
	{"https://example.com/teams/7/x", "other", "object-id"},
	{"https://example.com/join?invite_token=abc", "other", "secret-in-url"},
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
		"https://example.com/?x_passcode=1&passcode=" + secret, "https://example.com/?auth_key=" + secret, "https://example.com/?SAMLResponse=" + secret, "https://example.com/?connect.sid=" + secret,
		"https://example.com/?magic-token=" + secret, "https://example.com/?otp=" + secret, "https://example.com/?Authorization=" + secret, "https://example.com/?X-Amz-Signature=" + secret, "https://example.com/?X-Amz-Security-Token=" + secret,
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

func TestDisplayHidesPersonalData(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com/?a=1&email=bob@example.net&b=2":   "https://example.com/?a=1&email=REDACTED&b=2",
		"https://example.com/?Email=Bob%40example.net":         "https://example.com/?Email=REDACTED",
		"https://example.com/?dob=1990-04-01&ssn=078051120#x":  "https://example.com/?dob=REDACTED&ssn=REDACTED#x",
		"https://example.com/?user=bob@example.net&phone=":     "https://example.com/?user=REDACTED&phone=",
		"https://example.com/?user=bob&login=1&to=/home&dob=":  "https://example.com/?user=bob&login=1&to=/home&dob=",
		"https://example.com/?phone=01001234567&phone=0100123": "https://example.com/?phone=REDACTED&phone=0100123",
	} {
		if got := Display(raw); got != want {
			t.Errorf("%s is shown as %s, want %s", raw, got, want)
		}
	}
}

// text repeats characters that look random up to a length.
func text(alphabet string, n int) string { return strings.Repeat(alphabet, n/len(alphabet)+1)[:n] }

func hex(n int) string { return text("3f9a1c7e5b2d8046", n) }
func mix(n int) string { return text("x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0Sa", n) }

// Every format of every service, put together at run time, so that no scanner
// takes this file for a leak.
var serviceCases = map[string][]string{
	"AWS":             {"AKIA" + "QYLPMN5HHHFPZAM2", "ABSK" + mix(120)},
	"Azure":           {"AccountKey=" + mix(86) + "==", "SharedAccessKey=" + mix(43) + "=", "abc8Q~" + mix(34)},
	"Google Cloud":    {"GOCSPX-" + mix(28), "ya29." + mix(60)},
	"Alibaba Cloud":   {"LTAI" + mix(20)},
	"DigitalOcean":    {"dop_v1_" + hex(64)},
	"Cloudflare":      {"cfk_" + mix(40) + hex(8), "v1.0-" + hex(24) + "-" + hex(146)},
	"Heroku":          {"HRKU-AA" + mix(58)},
	"Databricks":      {"dapi" + hex(32)},
	"Supabase":        {"sbp_" + hex(40), "sb_secret_" + mix(31)},
	"PlanetScale":     {"pscale_tkn_" + mix(43)},
	"Netlify":         {"nfp_" + mix(36)},
	"Fly.io":          {"fo1_" + mix(43), "fm2_" + mix(120)},
	"Tailscale":       {"tskey-auth-" + mix(12) + "-" + mix(32)},
	"GitHub":          {"ghp_" + mix(36), "gho_" + mix(36), "ghu_" + mix(36), "ghs_" + mix(36), "ghr_" + mix(36), "github_pat_" + mix(82)},
	"GitLab":          {"glpat-" + mix(20), "gldt-" + mix(20), "glrt-" + mix(20), "glptt-" + hex(40), "glcbt-" + mix(20), "gloas-" + mix(64), "glsoat-" + mix(20), "glagent-" + mix(50)},
	"Atlassian":       {"ATATT3xFfG" + mix(80), "ATBB" + mix(32)},
	"npm":             {"npm_" + mix(36)},
	"PyPI":            {"pypi-AgEIcHlwaS5vcmc" + mix(60)},
	"RubyGems":        {"rubygems_" + hex(48)},
	"Docker Hub":      {"dckr_pat_" + mix(27)},
	"Artifactory":     {"AKCp" + mix(69)},
	"Terraform":       {mix(14) + ".atlasv1." + mix(67)},
	"HashiCorp Vault": {"hvs." + mix(95), "hvb." + mix(140)},
	"Pulumi":          {"pul-" + hex(40)},
	"Doppler":         {"dp.pt." + mix(43), "dp.st.prod." + mix(43), "dp.ct." + mix(43), "dp.sa." + mix(43)},
	"1Password":       {"ops_eyJ" + mix(260)},
	"CircleCI":        {"CCIPAT_" + mix(22) + "_" + hex(40)},
	"SonarQube":       {"sqp_" + hex(40), "sqa_" + hex(40), "squ_" + hex(40)},
	"Postman":         {"PMAK-" + hex(24) + "-" + hex(34)},
	"Sentry":          {"sntryu_" + hex(64), "sntrys_eyJ" + mix(80) + "_" + mix(43)},
	"Grafana":         {"glsa_" + mix(32) + "_" + hex(8), "glc_eyJ" + mix(80)},
	"Dynatrace":       {"dt0c01." + strings.ToUpper(mix(24)) + "." + strings.ToUpper(mix(64))},
	"Figma":           {"figd_" + mix(40), "figp_" + mix(40)},
	"Linear":          {"lin_api_" + mix(40)},
	"Notion":          {"ntn_12345678901" + mix(35)},
	"Stripe":          {"sk_live_" + mix(24), "rk_live_" + mix(24), "whsec_" + mix(32)},
	"Braintree":       {"access_token$production$" + hex(16) + "$" + hex(32)},
	"Square":          {"sq0csp-" + mix(43), "sq0atp-" + mix(22)},
	"Flutterwave":     {"FLWSECK-" + hex(32) + "-X"},
	"Plaid":           {"access-production-3f9a1c7e-5b2d-8046-9a1c-" + hex(12)},
	"Shopify":         {"shpat_" + hex(32), "shpca_" + hex(32), "shppa_" + hex(32), "shpss_" + hex(32)},
	"EasyPost":        {"EZAK" + mix(54)},
	"Shippo":          {"shippo_live_" + hex(40)},
	"Slack":           {"xoxb-" + "123456789012-" + mix(24), "xapp-1-" + "A012-345-" + hex(32)},
	"Telegram":        {"123456789:AA" + mix(33)},
	"SendGrid":        {"SG." + mix(22) + "." + mix(43)},
	"Mailgun":         {"key-" + hex(32)},
	"Mailchimp":       {hex(32) + "-us12"},
	"Brevo":           {"xkeysib-" + hex(64) + "-" + mix(16)},
	"HubSpot":         {"pat-na1-3f9a1c7e-5b2d-8046-9a1c-" + hex(12), "pat-eu1-3f9a1c7e-5b2d-8046-9a1c-" + hex(12)},
	"Facebook":        {"EAAB" + mix(120)},
	"OpenAI":          {"sk-proj-" + mix(60), "sk-svcacct-" + mix(60), "sk-admin-" + mix(60), "sk-" + mix(20) + "T3BlbkFJ" + mix(20)},
	"Anthropic":       {"sk-ant-api03-" + mix(93)},
	"Hugging Face":    {"hf_" + text("abQwErTyUiOpLkJhGfDsZxCvBnM", 34)},
	"OpenRouter":      {"sk-or-v1-" + hex(64)},
	"Groq":            {"gsk_" + mix(52)},
	"Replicate":       {"r8_" + mix(37)},
	"xAI":             {"xai-" + mix(80)},
	"Perplexity":      {"pplx-" + mix(48)},
	"LangSmith":       {"lsv2_pt_" + hex(32) + "_" + hex(10)},
}

func TestServiceCredentials(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range contentRules {
		for _, s := range r.services {
			if len(serviceCases[s.name]) == 0 {
				t.Errorf("no test for %s", s.name)
			}
			if !bytes.Contains(readme, []byte(s.name)) {
				t.Errorf("the README does not name %s", s.name)
			}
			for _, key := range serviceCases[s.name] {
				got := Content("example.com", []byte("x = \""+key+"\";"))
				if len(got) != 1 || got[0].Rule != r.ID || !strings.HasPrefix(got[0].Evidence, s.name+" ") {
					t.Errorf("%s: %+v for %s, want %s", s.name, got, key, r.ID)
					continue
				}
				if len(got[0].Evidence) > len(s.name)+len(" 1234…1234") {
					t.Errorf("%s: too much is shown: %s", s.name, got[0].Evidence)
				}
				if shown := Display("https://example.com/x/" + key); !strings.Contains(shown, urlx.Redacted) {
					t.Errorf("shown in full: %s", shown)
				}
			}
		}
	}
}

// Test credentials are put together at run time, so that no scanner takes this
// file for a leak.
var contentCases = []struct{ name, body, want string }{
	{"private key", "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA", 5), "private-key"},
	{"private key in a script", `k="-----BEGIN PRIVATE KEY-----\n` + strings.Repeat("MIIEowIBAAKCAQEA", 5), "private-key"},
	{"script that handles keys", `if(s.indexOf("-----BEGIN RSA PRIVATE KEY-----")>=0){parse(s)}`, ""},
	{"AWS", `accessKeyId:"AKIA` + `QYLPMN5HHHFPZAM2"`, "cloud-credential"},
	{"AWS example", `accessKeyId:"AKIA` + `IOSFODNN7EXAMPLE"`, ""},
	{"GitHub", "token ghp_" + "x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0Sa2Qe4", "code-credential"},
	{"Stripe", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", "payment-credential"},
	{"Slack webhook", "https://hooks.slack.com/services/" + "T02ABCDEF/B02ABCDEF/x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3", "chat-webhook"},
	{"Google", `key:"AIza` + `SyD4x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0S"`, "google-key"},
	{"JWT", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P", "jwt"},
	{"database address", "postgres://app:" + "x7Kq2mZ9@db.example.com:5432/app", "connection-string"},
	{"placeholder address", "postgres://user:password@localhost/db", ""},
	{"mail address after a URL", `<a href="https://example.com/">x</a> mail:me@example.com`, ""},
	{".env", "APP_ENV=production\nAPP_KEY=base64:x7Kq2mZ9pLw4\nDB_HOST=db\n", "env-secret"},
	{".env template", "APP_KEY=\nDB_PASSWORD=your_password_here\nDEBUG=0\n", ""},
	{"properties file", "spring.datasource.password=tiger7\nserver.port=80\n", "env-secret"},
	{"empty settings", "DB_PASSWORD=null\nAPI_KEY=${API_KEY}\nMAX_TOKEN=x\n", ""},
	{"parameters", `<a href="/x?password=abcdefgh1&token=abcdefgh2">`, ""},
	{"database settings", `"Server=db1;Database=shop;User Id=sa;Password=x7Kq2mZ9;"`, "connection-settings"},
	{"JDBC", "jdbc:mysql://db1/shop?user=app&password=x7Kq2mZ9", "connection-settings"},
	{"Supabase service key", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"supabase","ref":"abc","role":"service_role"}`)) + ".x7Kq2mZ9pLw4Rt6Y", "supabase-service-key"},
	{"Supabase public key", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"supabase","ref":"abc","role":"anon"}`)) + ".x7Kq2mZ9pLw4Rt6Y", ""},
	{"basic login", `headers:{"Authorization":"Basic YXBwOng3S3EybVo5"}`, "auth-header"},
	{"fixed token", `x.setRequestHeader("Authorization","Bearer x7Kq2mZ9pLw4Rt6Y")`, "auth-header"},
	{"login in btoa", `btoa("app:x7Kq2mZ9")`, "auth-header"},
	{"login from variables", "{Authorization:`Bearer ${token}`,a:\"Authorization: Bearer YOUR_TOKEN_1\"};btoa(\"user:password\")", ""},
	{"bcrypt hash", `{"hash":"$2y$10$` + `N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}`, "password-hash"},
	{"bcrypt hash from PHP", `{"hash":"$2y$10$` + `N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lh\/y"}`, "password-hash"},
	{"password", `{user:"app",password:"Winter2025!"}`, "assigned-password"},
	{"PHP password", `'password' => 'hY7kq2pw',`, "assigned-password"},
	{"texts about passwords", `{password:"Passwort123",pwd:"input-2",passwd:"/reset/Step2",password:"Geheim"}`, ""},
	{"filled password field", `<input type="password" name="p" value="x7Kq2m">`, "filled-password"},
	{"filled password field, other order", `<input value='x7Kq2m' name=p type=password>`, "filled-password"},
	{"password field", `<input type="password" name="p" value=""><input type="password" value="********"><input type="text" value="hello">`, ""},
	{"comment", `<!-- test account: login = demo, password: demo1 -->`, "comment"},
	{"comments without a login", `<!-- Forgot password link --><!-- login: --><p>password: x</p>`, ""},
	{"server code", "<?php\n$db = 1;", "server-code"},
	{"page about server code", `s="<?php echo 1"`, ""},
	{"bucket", `<?xml version="1.0"?><ListBucketResult xmlns="x"><Name>a</Name>`, "storage-listing"},
	{"personal fields", `{"name":"x","date_of_birth":"1990-04-01","iban":"DE89370400440532013000"}`, "personal-fields personal-fields"},
	{"labels of personal fields", `{"date_of_birth":"Date of birth","iban":"IBAN","cvv":null}`, ""},
	{"API description", `{"openapi":"3.0.1","info":{}}`, "api-description"},
	{"GraphQL schema", `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`, "api-description"},
	{"signed address", "https://acme.blob.core.windows.net/files/a.pdf?sv=2024&sp=rl&sig=x7Kq2mZ9pLw4Rt6Yv1Nb8Hc3Jd5Fg0Sa2Qe4Tz6Um8%3D", "signed-address cloud-storage"},
	{"identity pool", `IdentityPoolId:"eu-west-1:3f9a1c7e-5b2d-8046-9a1c-7e5b2d80463f"`, "identity-pool"},
	{"key ID in a signed address", "https://a.example/x?X-Amz-Credential=ASIA" + "QYLPMN5HHHFPZAM2%2F20260101", ""},
	{"assigned", `apiKey:"x7Kq2mZ9pLw4Rt6Yv1Nb"`, "assigned-secret"},
	{"PHP constant", `define('X', 'x'); $c['secret_key'] = 'x7Kq2mZ9pLw4Rt6Yv1Nb';`, "assigned-secret"},
	{"JSON", `{"client_secret": "x7Kq2mZ9pLw4Rt6Yv1Nb"}`, "assigned-secret"},
	{"translated label", `{password:"forgot-password-link",secret:"SECRET_KEY_FIELD"}`, ""},
	{"traceback", "<pre>Traceback (most recent call last)\n File", "error-details"},
	{"SQL error", "SQLSTATE[42000]: Syntax error", "database-error"},
	{"JavaScript error", "TypeError: x\n    at Shop.find (/srv/app/shop.js:10:5)", "error-details server-path"},
	{"phpinfo", "<html><title>phpinfo()</title>", "debug-output"},
	{"Spring settings", `{"activeProfiles":["prod"],"propertySources":[]}`, "debug-output debug-output"},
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
	{"cloud services", "https://a1b2c3.execute-api.eu-west-1.amazonaws.com/prod shop.x1.eu-west-1.rds.amazonaws.com", "cloud-resource cloud-resource"},
	{"documentation account", `"arn:aws:iam::123456789012:role/x"`, ""},
	{"storage", "https://acme-assets.s3.eu-west-1.amazonaws.com/a.png", "cloud-storage"},
	{"other storage", "gs://acme-exports/x https://acme.fra1.digitaloceanspaces.com/y", "cloud-storage cloud-storage"},
	{"ordinary page", "<html><body><form><input type=password name=password></form></body></html>", ""},
}

// maxText is as much as ORCA reads of a page.
const maxText = 4 << 20

func read(host string, body []byte, kind, encoding string, truncated bool) (model.ContentState, []model.ContentMatch) {
	text, state := Text(body, kind, encoding, truncated, maxText)
	return state, Content(host, text)
}

func TestContent(t *testing.T) {
	for _, c := range contentCases {
		state, matches := read("www.example.com", []byte(c.body), "text/html", "", false)
		var got []string
		for _, m := range matches {
			got = append(got, m.Rule)
			if r := Find(m.Rule); r.secret && r.ID != "chat-webhook" && r.ID != "connection-string" && len(m.Evidence) > 30 {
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
	got := Content("example.com", []byte("a\nb\n"+key+" "+key+"\npostgres://app:"+"x7Kq2mZ9@db.example.com/"))
	want := []model.ContentMatch{{Rule: "cloud-credential", Evidence: "AWS AKIA…ZAM2", Line: 3, Count: 2},
		{Rule: "connection-string", Evidence: "postgres://REDACTED@db.example.com", Line: 4, Count: 1}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	var many strings.Builder
	for i := range 50 {
		fmt.Fprintf(&many, "ORA-%05d: ", i)
	}
	if got := Content("example.com", []byte(many.String())); len(got) != maxPerRule {
		t.Errorf("one page reports %d matches of a rule", len(got))
	}
}

// A page can be full of matches. Without a limit on the parts that are
// searched, these take 20 seconds and more.
func TestContentTime(t *testing.T) {
	for _, unit := range []string{".azurewebsites.net", "a.r2.dev", "eyJhbGciOiJIUzI1NiIsInR5."} {
		start := time.Now()
		Content("www.example.com", []byte(strings.Repeat(unit, 1<<20/len(unit))))
		if d := time.Since(start); d > 12*time.Second {
			t.Errorf("%s takes %s", unit, d)
		}
	}
}

// Text with many hints is searched in parts. No match may get lost, cut off or
// counted twice where two parts meet.
func TestContentLong(t *testing.T) {
	var page strings.Builder
	for i := range maxDetails {
		fmt.Fprintf(&page, `%s"http://db%d.shop.corp:8080/%s";`, strings.Repeat("x.corpx ", 100+i), i, strings.Repeat("y", 385))
	}
	seen := map[string]bool{}
	for start := range 10 { // the parts meet somewhere else each time
		got := Content("example.com", []byte(strings.Repeat(" ", start*37)+page.String()))
		if len(got) != maxDetails {
			t.Fatalf("%d matches", len(got))
		}
		for _, m := range got {
			seen[m.Evidence] = true
			if m.Count != 1 || len(m.Evidence) != maxEvidence+len("…") {
				t.Errorf("%+v", m)
			}
		}
	}
	if len(seen) != maxDetails {
		t.Errorf("%d different matches", len(seen))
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
		state, matches := read("example.com", c.body, c.kind, c.encoding, c.truncated)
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
	count := regexp.MustCompile(`[{,]([0-9]+)`)
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] || r.Title == "" || r.Why == "" || r.Check == "" || r.Priority == None {
			t.Errorf("rule %+v", r)
		}
		seen[r.ID] = true
		for _, m := range count.FindAllStringSubmatch(r.Pattern, -1) {
			if n, _ := strconv.Atoi(m[1]); n > 255 {
				t.Errorf("%s repeats something %d times, and the grep of macOS allows 255", r.ID, n)
			}
		}
		if r.Where == InContent && len(r.hints) == 0 && !r.ownDomain {
			t.Errorf("%s has no hints", r.ID)
		}
		for _, h := range r.hints {
			if !r.caseSensitive && h != strings.ToLower(h) {
				t.Errorf("%s: hint %q can never match", r.ID, h)
			}
		}
	}
	for i, id := range map[int]string{groupManagement: "management", groupAPI: "api", groupSensitive: "sensitive", groupScript: "javascript", groupStatic: "static", groupOther: "other"} {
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
		Content("example.com", body)
	}
}

// The values are listed without the text around them.
func TestInternalDetails(t *testing.T) {
	body := `{"a":"https://billing.corp:8443/api?key=1","b":"postgres://app:x7Kq2mZ9@db.acme.corp:5432/shop","c":"http://10.20.4.17/x"} ` +
		`"https://DEV.example.com/login" "/api/internal/users/7?x=1" (/srv/shop/reports.py)`
	matches := Content("example.com", []byte(body))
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

// A stack trace matches with every line, and is still one thing to check.
func TestOneLeadPerPage(t *testing.T) {
	key := func(rule, address, evidence string) string {
		h, ok := ContentHit(record(t, address).URL, model.ContentMatch{Rule: rule, Evidence: evidence})
		if !ok {
			t.Fatalf("no rule %s", rule)
		}
		return h.Key
	}
	a := key("error-details", "https://a.test/orders/1", "at x (/srv/a.js:1:2)")
	if b := key("error-details", "https://a.test/orders/2", "at y (/srv/b.js:3:4)"); a != b {
		t.Errorf("%q and %q", a, b)
	}
	if b := key("error-details", "https://a.test/users", "at x (/srv/a.js:1:2)"); a == b {
		t.Error("two pages share a lead")
	}
	if key("cloud-credential", "https://a.test/", "AWS AKIA…1") == key("cloud-credential", "https://a.test/", "AWS AKIA…2") {
		t.Error("two credentials share a lead")
	}
}
