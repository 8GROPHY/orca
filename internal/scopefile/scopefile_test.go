package scopefile

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/urlx"
)

func rules(f *File) []string {
	var out []string
	for _, r := range f.Rules {
		if r.Exclude {
			r.Pattern = "!" + r.Pattern
		}
		out = append(out, r.Pattern)
	}
	return out
}

func TestHackerOne(t *testing.T) {
	const file = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at\n" +
		"*.example.com,WILDCARD,\"Do not test\npayments, please.\",true,true,,,,critical,,2024-01-01 00:00:00 UTC,2024-01-01 00:00:00 UTC\n" +
		"https://app.example.org/,URL,,false,true,,,,critical,,,\n" +
		"\"one.example.net, two.example.net\",URL,,true,true,,,,critical,,,\n" +
		"example.org/shop,URL,,true,true,,,,critical,,,\n" +
		"192.0.2.0/28,CIDR,,true,true,,,,critical,,,\n" +
		"com.example.app,GOOGLE_PLAY_APP_ID,,true,true,,,,critical,,,\n" +
		"api-*.example.org,WILDCARD,,true,true,,,,critical,,,\n" +
		"https://blog.example.com/,URL,,false,false,,,,none,,,\n" +
		"https://www.example.com/careers,URL,,false,false,,,,none,,,\n" +
		"*.corp.example.com,WILDCARD,,false,false,,,,none,,,\n" +
		"com.example.old,APPLE_STORE_APP_ID,,false,false,,,,none,,,\n"
	want := []string{"*.example.com", "https://app.example.org/", "one.example.net", "two.example.net", "https://example.org/shop", "http://example.org/shop",
		"192.0.2.0/28", "!blog.example.com", "!https://www.example.com/careers", "!*.corp.example.com"}
	// Spreadsheets save the file with other separators and a byte order mark.
	tabs := "\ufeff" + strings.ReplaceAll(strings.ReplaceAll(file, "\"one.example.net, two.example.net\"", "one.example.net two.example.net"), ",", "\t")
	tabs = strings.ReplaceAll(tabs, "payments\t please", "payments, please")
	for name, text := range map[string]string{"commas": file, "tabs": tabs} {
		f, err := Read(strings.NewReader(text), Options{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := rules(f); f.Format != HackerOne || !slices.Equal(got, want) {
			t.Errorf("%s: %s\n%s", name, f.Format, strings.Join(got, "\n"))
		}
		if len(f.Skipped) != 2 || f.Skipped[0].Entry != "com.example.app" || f.Skipped[1].Entry != "api-*.example.org" {
			t.Errorf("%s: skipped %+v", name, f.Skipped)
		}
		if len(f.Notes) != 2 || !strings.Contains(f.Notes[0], "instructions for 1 ") || !strings.Contains(f.Notes[1], "1 of these assets pay no bounty") {
			t.Errorf("%s: notes %q", name, f.Notes)
		}
	}
	f, err := Read(strings.NewReader(file), Options{BountyOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := rules(f); slices.Contains(got, "https://app.example.org/") || !slices.Contains(got, "!blog.example.com") {
		t.Errorf("only with a bounty: %q", got)
	}
}

func TestErrors(t *testing.T) {
	const header = "identifier,asset_type,eligible_for_submission\n"
	for text, want := range map[string]string{
		"": "no rule",
		header + "example.com,URL,true\napi-*.example.com,WILDCARD,false\n": `exclusion "api-*.example.com"`,
		header + "example.com,URL,maybe\n":                                  "neither true nor false",
		"identifier,asset_type\nexample.com,URL\n":                          "eligible_for_submission is missing",
		header + "com.example.app,GOOGLE_PLAY_APP_ID,true\n":                "no rule",
		"example.com\n*.com\n!a b\n":                                        "line 3",
		"{":                                                                 "not a Burp Suite project file",
		`{"proxy":{}}`:                                                      "as Burp Suite writes it",
		`{"target":{"scope":{"include":[{"host":"^a\\.test$"}],"exclude":[{"host":"^(x|y)\\.a\\.test$"}]}}}`:             "exclusion",
		`{"target":{"scope":{"include":[{"host":"^a\\.test$"}],"exclude":[{"host":"^a\\.test$","file":".*logout.*"}]}}}`: "for paths",
	} {
		if f, err := Read(strings.NewReader(text), Options{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v", text, f, err)
		}
	}
	if _, err := Read(strings.NewReader("example.com"), Options{BountyOnly: true}); err == nil {
		t.Error("a list of rules says nothing about bounties")
	}
}

func TestLines(t *testing.T) {
	f, err := Read(strings.NewReader("# my program\r\nexample.com\r\n*.example.com\r\n!admin.example.com\r\n\r\nexample.com\r\n"), Options{})
	if err != nil || f.Format != Rules || strings.Join(rules(f), " ") != "example.com *.example.com !admin.example.com" {
		t.Errorf("%+v %v", f, err)
	}
}

func burp(t *testing.T, list string, entries ...burpEntry) (*File, error) {
	t.Helper()
	include := []burpEntry{{Host: `^other\.test$`}}
	if list == "include" {
		include = nil
	}
	lists := map[string][]burpEntry{"include": include}
	lists[list] = append(lists[list], entries...)
	b, err := json.Marshal(map[string]any{"target": map[string]any{"scope": lists}})
	if err != nil {
		t.Fatal(err)
	}
	return Read(strings.NewReader(string(b)), Options{})
}

func TestBurp(t *testing.T) {
	off := false
	for _, c := range []struct {
		list string
		e    burpEntry
		want string // of all rules, or the reason for a failure
	}{
		{"include", burpEntry{Protocol: "https", Host: `^www\.a\.test$`, Port: "^443$", File: "^/.*"}, "https://www.a.test/"},
		{"include", burpEntry{Protocol: "any", Host: `^.*\.a\.test$`}, "*.a.test"},
		{"include", burpEntry{Protocol: "http", Host: `^(.*\.)?a\.test$`}, "http://a.test/ *.a.test:80"},
		{"include", burpEntry{Protocol: "https", Host: `^a\.test$`, Port: "^(443|8443)$", File: `^/app/.*`}, "https://a.test/app https://a.test:8443/app"},
		{"include", burpEntry{Prefix: "https://a.test/app"}, "https://a.test/app"},
		{"include", burpEntry{Prefix: "a.test", Subdomains: true}, "a.test *.a.test"},
		{"include", burpEntry{Prefix: "https://a.test", Subdomains: true}, "https://a.test/ *.a.test:443"},
		{"include", burpEntry{Host: `^[^.]+\.a\.test$`}, "no rule"}, // ORCA's wildcard would be wider
		{"include", burpEntry{Host: `^a\.test$`, File: `^/page$`}, "no rule"},
		{"include", burpEntry{Host: `^a\.test$`, Enabled: &off}, "no rule"},
		{"exclude", burpEntry{Host: `^b\.test$`, Enabled: &off}, "other.test"},
		{"exclude", burpEntry{Host: `^[^.]+\.a\.test$`}, "other.test !*.a.test"},
		{"exclude", burpEntry{Host: `^(.*\.)?a\.test$`, Port: "443"}, "other.test !a.test !*.a.test"},
		{"exclude", burpEntry{Host: `a\.test$`}, "expression for hosts"}, // also bana.test
		{"exclude", burpEntry{Protocol: "https", Host: `^a\.test$`, Port: "^443$", File: `^/logout.*`}, "other.test !https://a.test/logout*"},
		{"exclude", burpEntry{Protocol: "https", Host: `^a\.test$`, File: `^/logout.*`}, "path on all ports"},
		{"exclude", burpEntry{Prefix: "https://a.test/logout"}, "other.test !https://a.test/logout*"},
		{"exclude", burpEntry{Prefix: "https://a.test/"}, "other.test !a.test"},
		{"exclude", burpEntry{Prefix: "https://a.test/x", Subdomains: true}, "path on all subdomains"},
	} {
		f, err := burp(t, c.list, c.e)
		got := fmt.Sprint(err)
		if err == nil {
			got = strings.Join(rules(f), " ")
		}
		if got != c.want && (err == nil || !strings.Contains(got, c.want)) {
			t.Errorf("%s %s: %s, want %s", c.list, c.e, got, c.want)
		}
	}
}

// TestBurpIsNeverWider compares the rules with the expressions themselves.
func TestBurpIsNeverWider(t *testing.T) {
	hosts := []string{`^a\.test$`, `^.*\.a\.test$`, `^(.*\.)?a\.test$`, `^[^.]+\.a\.test$`, `a\.test$`, `^[\w-]+\.a\.test$`, `^([\w-]+\.)*a\.test$`, `^b\.a\.test$`, `^.+a\.test$`}
	files := []string{"", `^/.*`, `^/app.*`, `^/app/.*`, `^/app`, `^/app$`, `.*`, `^/$`, `/app`, `^/a(pp|b).*`}
	ports := []string{"", "^443$", "443", "^(80|443)$", "^8443$"}
	var urls []urlx.URL
	for _, h := range []string{"a.test", "b.a.test", "c.b.a.test", "xa.test", "a.test.evil.test", "b.test"} {
		for _, p := range []string{"", ":8443"} {
			for _, path := range []string{"/", "/app", "/app/x", "/application", "/app.php", "/x/app", "/ab"} {
				for _, scheme := range []string{"http://", "https://"} {
					u, err := urlx.Parse(scheme + h + p + path)
					if err != nil {
						t.Fatal(err)
					}
					urls = append(urls, u)
				}
			}
		}
	}
	translated := 0
	for _, h := range hosts {
		for _, file := range files {
			for _, port := range ports {
				for _, protocol := range []string{"any", "http", "https"} {
					e := burpEntry{Protocol: protocol, Host: h, Port: port, File: file}
					for _, exclude := range []bool{false, true} {
						texts, err := e.rules(exclude)
						if err != nil {
							continue
						}
						translated++
						var parsed []scope.Rule
						for _, text := range texts {
							r, err := scope.ParseRule(text, exclude)
							if err != nil {
								t.Fatalf("%s gives %q: %v", e, text, err)
							}
							parsed = append(parsed, r)
						}
						for _, u := range urls {
							// A rule for /app/ includes /app, too.
							service := regexp.MustCompile(h).MatchString(u.Host) && regexp.MustCompile(port).MatchString(fmt.Sprint(u.Port)) &&
								(regexp.MustCompile(file).MatchString(u.Path) || !exclude && strings.TrimPrefix(file, "^") == u.Path+"/.*")
							burps := service && (protocol == "any" || protocol == u.Scheme)
							d := scope.NewPolicy(parsed).CheckURL(u)
							if !exclude && d.Allowed && !burps && !(service && strings.HasPrefix(d.Rule, "*.")) {
								t.Errorf("%s includes %s, and %q does not", texts, u.Normalized, e)
							}
							if exclude && burps && d.Reason != "excluded by rule" {
								t.Errorf("%q excludes %s, and %s does not", e, u.Normalized, texts)
							}
						}
					}
				}
			}
		}
	}
	if translated < 300 {
		t.Errorf("only %d entries were translated", translated)
	}
}
