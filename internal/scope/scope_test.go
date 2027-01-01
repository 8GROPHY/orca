package scope

import (
	"net/netip"
	"testing"

	"github.com/8GROPHY/orca/internal/urlx"
)

func policy(t *testing.T, include, exclude []string) *Policy {
	t.Helper()
	var rules []Rule
	add := func(ss []string, ex bool) {
		for _, s := range ss {
			r, err := ParseRule(s, ex)
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, r)
		}
	}
	add(include, false)
	add(exclude, true)
	return NewPolicy(rules)
}

func TestCheckURL(t *testing.T) {
	p := policy(t,
		[]string{"example.com", "*.example.com", "port.test:8443", "https://paths.test/app/", "10.0.0.0/24"},
		[]string{"admin.example.com", "*.corp.example.com", "https://example.com/Private", "https://example.com/internal*", "10.0.0.9"})
	for in, want := range map[string]bool{
		"https://example.com/":                   true,
		"http://example.com:8080/":               true,
		"https://a.b.example.com/":               true,
		"https://evilexample.com/":               false,
		"https://example.com.evil.test/":         false,
		"https://example.com@evil.test/":         false,
		"https://admin.example.com/":             false,
		"https://x.admin.example.com/":           true, // exact rules cover one host
		"https://x.corp.example.com/":            false,
		"https://example.com/private":            false,
		"http://example.com/private/x":           false,
		"https://example.com/privateer":          true,
		"https://example.com/internal":           false,
		"http://example.com/Internal-api/x":      false,
		"https://example.com/x/../internal.php":  false,
		"https://example.com/x/internal":         true,
		"https://example.com/%70rivate":          false,
		"https://example.com/%2570rivate":        false,
		"https://example.com//private":           false,
		"https://example.com/x/../private":       false,
		"https://example.com/x/%2e%2e%2fprivate": false,
		"https://example.com/private;v=1/x":      false,
		`https://example.com/x\..\private`:       false,
		"https://port.test:8443/":                true,
		"https://port.test/":                     false,
		"https://paths.test/app":                 true,
		"https://paths.test/app/x":               true,
		"https://paths.test/apple":               false,
		"https://paths.test/":                    false,
		"http://paths.test/app/":                 false,
		"https://paths.test/app/../secret":       false,
		"https://paths.test/app/%2e%2e/secret":   false,
		"https://paths.test/app/..;/secret":      false,
		"http://10.0.0.5/":                       true,
		"http://10.0.0.9/":                       false,
		"http://10.0.1.5/":                       false,
	} {
		u, err := urlx.Parse(in)
		if err != nil {
			t.Fatal(in, err)
		}
		if got := p.CheckURL(u); got.Allowed != want {
			t.Errorf("CheckURL(%q) = %+v, want %v", in, got, want)
		}
	}
}

func TestEmptyPolicyDeniesEverything(t *testing.T) {
	u, _ := urlx.Parse("https://example.com/")
	if NewPolicy(nil).CheckURL(u).Allowed || NewPolicy(nil).CheckHost("example.com").Allowed {
		t.Fatal("empty policy allowed a target")
	}
}

func TestCheckHost(t *testing.T) {
	p := policy(t, []string{"*.example.com", "https://paths.test/app"}, []string{"admin.example.com", "https://a.example.com/x"})
	for h, want := range map[string]bool{
		"a.example.com": true, "example.com": false, "admin.example.com": false, "paths.test": false,
	} {
		if got := p.CheckHost(h); got.Allowed != want {
			t.Errorf("CheckHost(%q) = %+v", h, got)
		}
	}
}

func TestCheckAddr(t *testing.T) {
	p := policy(t, []string{"example.com", "127.0.0.1/32"}, []string{"8.8.8.8"})
	for a, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": false, "127.0.0.1": true, "127.0.0.2": false, "10.1.1.1": false,
		"169.254.169.254": false, "::1": false, "::ffff:10.0.0.1": false, "fe80::1": false, "fd00::1": false,
		"64:ff9b::a00:1": false, "100.64.1.1": false, "0.0.0.0": false, "224.0.0.1": false, "2606:4700::1": true,
	} {
		if got := p.CheckAddr(netip.MustParseAddr(a)); got.Allowed != want {
			t.Errorf("CheckAddr(%s) = %+v", a, got)
		}
	}
}

func TestParseRuleRejects(t *testing.T) {
	for _, s := range []string{"", "*", "*.com", "a.*.example.com", "https://*.example.com/", "example.com/path",
		"https://example.com/a*", "https://example.com/?q=1", "https://u:p@example.com/", "exa mple.com"} {
		if r, err := ParseRule(s, false); err == nil {
			t.Errorf("ParseRule(%q) accepted as %q", s, r.Pattern)
		}
	}
}

func TestParseIncludeRefusesPublicSuffixes(t *testing.T) {
	for text, ok := range map[string]bool{"*.co.uk": false, "*.CO.UK:443": false, "*.com.eg": false,
		"*.example.co.uk": true, "example.co.uk": true, "*.github.io": true, "*.corp.internal": true, "192.0.2.0/24": true} {
		if _, err := ParseInclude(text); (err == nil) != ok {
			t.Errorf("ParseInclude(%q): %v", text, err)
		}
	}
	if _, err := ParseRule("*.co.uk", true); err != nil {
		t.Errorf("exclusion: %v", err)
	}
}

func TestBelow(t *testing.T) {
	p := policy(t, []string{"example.com", "*.shop.example.org", "api.example.net", "10.0.0.0/8", "https://www.example.edu/app"}, []string{"*.example.com"})
	for domain, want := range map[string]bool{
		"example.com": false, "shop.example.org": true, "example.org": true, "eu.shop.example.org": true,
		"example.net": true, "api.example.net": false, "le.net": false, "example.edu": true, "other.test": false,
	} {
		if got := p.Below(domain); got != want {
			t.Errorf("Below(%s) = %v", domain, got)
		}
	}
}
