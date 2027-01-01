package urlx

import (
	"reflect"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Example.COM":                "https://example.com/",
		"https://example.com:443/a":          "https://example.com/a",
		"http://example.com:443/a":           "http://example.com:443/a",
		"https://example.com./a":             "https://example.com/a",
		"https://bücher.example/ü":           "https://xn--bcher-kva.example/ü",
		"https://user:pw@example.com/a":      "https://example.com/a",
		"https://example.com/a#frag":         "https://example.com/a",
		"https://example.com/%7euser/%2f%2F": "https://example.com/~user/%2F%2F",
		"https://example.com/100%":           "https://example.com/100%",
		"https://example.com/%zz":            "https://example.com/%zz",
		"https://example.com?q=1":            "https://example.com/?q=1",
		"https://example.com/a?":             "https://example.com/a?",
		"https://example.com/a?b=2&a=1&b=3":  "https://example.com/a?b=2&a=1&b=3",
		"https://example.com//a/../b":        "https://example.com//a/../b",
		"https://my_app.example.com/":        "https://my_app.example.com/",
		"http://[2001:DB8::1]:8080/x":        "http://[2001:db8::1]:8080/x",
		"http://[::ffff:127.0.0.1]/":         "http://127.0.0.1/",
		"wss://example.com/socket":           "wss://example.com/socket",
	}
	for in, want := range cases {
		u, err := Parse(in)
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if u.Normalized != want {
			t.Errorf("Parse(%q) = %q, want %q", in, u.Normalized, want)
		}
		if u.Original != in {
			t.Errorf("original not preserved: %q", u.Original)
		}
		again, err := Parse(u.Normalized)
		if err != nil || again.Normalized != u.Normalized {
			t.Errorf("normalization of %q is not idempotent: %q %v", in, again.Normalized, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{
		"", "example.com", "ftp://example.com/", "javascript://x/", "https:///a", "https://exa mple.com/",
		"https://example.com/\x1b[31m", "https://example.com/a\nb", "http://2130706433/", "http://127.1/",
		"http://0x7f.0x1/", "http://example.com:99999/", "http://example.com:0/", "http://[::1/", "http://a..b/",
		"http://-a.com/", "http://../", "http://a/b" + string(make([]byte, 3)),
	} {
		if u, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted as %q", in, u.Normalized)
		}
	}
}

func TestBackslashDoesNotHideHost(t *testing.T) {
	u, err := Parse(`https://evil.test\@example.com/`)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "evil.test" {
		t.Fatalf("host = %q", u.Host)
	}
}

func TestRegisteredDomain(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.com": "example.com", "a.example.co.uk": "example.co.uk", "co.uk": "co.uk",
		"foo.github.io": "foo.github.io", "127.0.0.1": "127.0.0.1", "localhost": "localhost",
	} {
		if got := RegisteredDomain(in); got != want {
			t.Errorf("RegisteredDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDerivedFields(t *testing.T) {
	u, _ := Parse("https://example.com/static/App.JS?b=1&a=2&b=3&=x")
	if u.Extension() != "js" || !u.IsJavaScript() {
		t.Errorf("extension = %q", u.Extension())
	}
	if got := u.ParamNames(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("params = %v", got)
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@example.com/a?x=1":                  "https://REDACTED@example.com/a?x=1",
		"https://example.com/a?access_token=abc&id=5":    "https://example.com/a?access_token=REDACTED&id=5",
		"https://example.com/a?API-Key=abc&token=":       "https://example.com/a?API-Key=REDACTED&token=",
		"https://example.com/cb#access_token=abc&x=1":    "https://example.com/cb#access_token=REDACTED&x=1",
		"https://example.com/#/reset?token=abc":          "https://example.com/#/reset?token=REDACTED",
		"https://example.com/a?%74oken=abc":              "https://example.com/a?%74oken=REDACTED",
		"https://example.com/a?keyword=x&monkey=y&id=@a": "https://example.com/a?keyword=x&monkey=y&id=@a",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com": true, "a.b.example.co.uk": true, "me.github.io": true, "xn--bcher-kva.example.org": true,
		"com": false, "co.uk": false, "github.io": false, "localhost": false, "db.corp.internal": false, "printer.local": false, "example.test": false,
	} {
		if got := IsPublic(host); got != want {
			t.Errorf("IsPublic(%s) = %v", host, got)
		}
	}
}
