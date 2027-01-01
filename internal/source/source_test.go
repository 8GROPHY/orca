package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

type trip func(*http.Request) (*http.Response, error)

func (f trip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(r *http.Request, status int, body string, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func ask(t *testing.T, r *Runner, names ...string) []model.SourceStats {
	t.Helper()
	stats, err := r.Ask(t.Context(), Question{Domain: "example.com", Subdomains: true, Names: names}, func(Finding) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return stats
}

// Whatever a service answers, the error says what to do about it and never
// holds the key, not even when the service repeats it.
func TestFailures(t *testing.T) {
	const secret = "s3cr3t/key+value"
	for _, c := range []struct {
		name, source string
		status       int
		body         string
		header       []string
		err          error
		requests     int64
		state, want  string
	}{
		{"refused key", "shodan", 401, `{"error":"Invalid API key ` + secret + `"}`, nil, nil, 1, StateFailed, "the key was refused (HTTP 401): Invalid API key ***"},
		{"quota", "fullhunt", 402, "", nil, nil, 1, StateFailed, "the quota is used up (HTTP 402)"},
		{"rate limit", "chaos", 429, "", nil, nil, 3, StateFailed, "the rate limit is reached (HTTP 429)"},
		{"long wait", "chaos", 429, "", []string{"Retry-After", "3600"}, nil, 1, StateFailed, "the rate limit is reached (HTTP 429)"},
		{"GitHub's limit", "github", 403, `{"message":"API rate limit exceeded"}`, []string{"X-RateLimit-Remaining", "0"}, nil, 3, StateFailed, "the rate limit is reached (HTTP 403): API rate limit exceeded"},
		{"outage", "anubis", 502, "<html>Bad gateway</html>", nil, nil, 3, StateFailed, "the service failed (HTTP 502)"},
		{"blocked", "anubis", 403, "<html>", nil, nil, 1, StateFailed, "the request was refused (HTTP 403)"},
		{"unknown domain", "anubis", 404, "", nil, nil, 1, StateNothing, ""},
		{"web page", "anubis", 200, "<!doctype html>", nil, nil, 1, StateFailed, "the answer could not be read: it is a web page"},
		{"other format", "shodanct", 200, `{"error":"no such domain"}`, nil, nil, 1, StateFailed, "the answer could not be read: no such domain"},
		{"no connection", "shodan", 0, "", nil, fmt.Errorf("dial https://api.shodan.io/?key=%s: refused", "s3cr3t%2Fkey%2Bvalue"), 3, StateFailed, "no answer: dial https://api.shodan.io/?key=***: refused"},
		{"error in a good answer", "fofa", 200, `{"error":true,"errmsg":"[-700] Account Invalid api key"}`, nil, nil, 1, StateFailed, "the key was refused: [-700] Account Invalid api key"},
		{"text instead of hosts", "hackertarget", 200, "API count exceeded - Increase Quota with Membership", nil, nil, 1, StateFailed, "the quota is used up: the quota is used up, API count exceeded - Increase Quota with Membership"},
		{"nothing", "crtsh", 200, "[]", nil, nil, 1, StateNothing, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys := keysFor(c.source)
			for k := range keys.values {
				keys.values[k] = secret
			}
			r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
				if c.err != nil {
					return nil, c.err
				}
				return reply(r, c.status, c.body, c.header...), nil
			}), Config{Keys: keys})
			st := ask(t, r, c.source)[0]
			if st.State != c.state || st.Error != c.want || st.Requests != c.requests {
				t.Errorf("got %s %q after %d requests, want %s %q after %d", st.State, st.Error, st.Requests, c.state, c.want, c.requests)
			}
		})
	}
}

// Every source survives an answer that makes no sense, and no error shows a
// key.
func TestNonsense(t *testing.T) {
	for _, body := range []string{"", "null", "[]", "{}", "[null]", `"key-1"`, `{"error":"bad key-1","data":"key-2","results":7}`, "\x00\xff", "<html>key-1</html>"} {
		for _, status := range []int{200, 400, 500} {
			var names []string
			for _, s := range All() {
				names = append(names, s.Name)
			}
			keys := keysFor(names...)
			keys.values["REDHUNTLABS_API_URL"] = "https://rhl.test/v1"
			r := runner(t, trip(func(r *http.Request) (*http.Response, error) { return reply(r, status, body), nil }), Config{Keys: keys})
			for _, st := range ask(t, r) {
				if len(registry[st.Name].Keys) > 0 && strings.Contains(st.Error, "key-") {
					t.Errorf("%s shows a key: %s", st.Name, st.Error)
				}
				if st.URLs+st.Hosts > 0 {
					t.Errorf("%s found something in %q", st.Name, body)
				}
			}
		}
	}
}

// One source that fails takes nothing away from the others.
func TestFallback(t *testing.T) {
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "anubisdb.com":
			return reply(r, 200, `["a.example.com","b.example.com"]`), nil
		case "ctl.shodan.io":
			return reply(r, 200, `["b.example.com"]`), nil
		}
		return nil, errors.New("connection refused")
	}), Config{Keys: &Keys{}})
	stats := ask(t, r)
	if len(stats) < 10 {
		t.Fatalf("only %d sources work without a key", len(stats))
	}
	for _, st := range stats {
		want := model.SourceStats{State: StateFailed}
		switch st.Name {
		case "anubis":
			want = model.SourceStats{State: StateAnswered, Hosts: 2, OnlyHere: 1}
		case "shodanct":
			want = model.SourceStats{State: StateAnswered, Hosts: 1}
		}
		if st.State != want.State || st.Hosts != want.Hosts || st.OnlyHere != want.OnlyHere {
			t.Errorf("%+v, want %+v", st, want)
		}
	}
	if p := Problems(stats); len(p) != 1 || !strings.HasPrefix(p[0], fmt.Sprintf("%d of %d sources failed: ", len(stats)-2, len(stats))) {
		t.Error(p)
	}
}

// A source that refused the key is not asked again in the same run. One that
// was only unreachable is, a few times.
func TestLeftOutAfterFailure(t *testing.T) {
	var shodanAsked, anubisAsked atomic.Int32
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.shodan.io" {
			shodanAsked.Add(1)
			return reply(r, 401, ""), nil
		}
		anubisAsked.Add(1)
		return reply(r, 500, ""), nil
	}), Config{Keys: keysFor("shodan")})
	for round := range 5 {
		stats := ask(t, r, "anubis", "shodan")
		want := []string{StateFailed, StateFailed}
		if round > 0 {
			want[1] = StateLeftOut
		}
		if round >= maxFailures {
			want[0] = StateLeftOut
		}
		if got := []string{stats[0].State, stats[1].State}; !slices.Equal(got, want) {
			t.Errorf("round %d: %v, want %v", round, got, want)
		}
	}
	if s, a := shodanAsked.Load(), anubisAsked.Load(); s != 1 || a != maxFailures*maxAttempts {
		t.Errorf("shodan was asked %d times, anubis %d times", s, a)
	}
}

// A source waits between its requests, as long as the service says, and after
// an interrupted answer it starts again without reporting anything twice.
func TestWaiting(t *testing.T) {
	var asked atomic.Int32
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		switch asked.Add(1) {
		case 1:
			return reply(r, 429, "", "Retry-After", "7"), nil
		case 2:
			res := reply(r, 200, "")
			res.Body = io.NopCloser(io.MultiReader(strings.NewReader("https://example.com/1\n"), iotestErr{}))
			return res, nil
		}
		return reply(r, 200, "https://example.com/1\nhttps://example.com/2\n"), nil
	}), Config{Keys: &Keys{}})
	var waits []time.Duration
	r.client.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d.Round(time.Second))
		r.states["wayback"].pause = time.Time{}
		return nil
	}
	if st := ask(t, r, "wayback")[0]; st.State != StateAnswered || st.URLs != 2 || st.Hosts != 1 || st.Requests != 3 {
		t.Errorf("%+v", st)
	}
	if want := []time.Duration{8 * time.Second, 4 * time.Second}; !slices.Equal(waits, want) { // 8s: twice the usual distance
		t.Errorf("waited %v, want %v", waits, want)
	}
}

type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestRetryAfter(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, value string
		more        []string
		want        time.Duration
	}{
		{"Retry-After", "30", nil, 30 * time.Second},
		{"Retry-After", "0.5", nil, 500 * time.Millisecond},
		{"Retry-After", "Fri, 01 Jan 2027 12:02:00 GMT", nil, 2 * time.Minute},
		{"Retry-After", "Fri, 01 Jan 2027 11:00:00 GMT", nil, 0},
		{"Retry-After", "soon", nil, 0},
		{"X-Limited-For", "344.24ms", nil, 344240 * time.Microsecond},
		{"X-Rate-Limit-Reset-After", "12", []string{"X-Rate-Limit-Remaining", "0"}, 12 * time.Second},
		{"X-Rate-Limit-Reset-After", "12", []string{"X-Rate-Limit-Remaining", "4"}, 0},
		{"X-RateLimit-Reset", fmt.Sprint(now.Unix() + 40), []string{"X-RateLimit-Remaining", "0"}, 40 * time.Second},
	} {
		h := http.Header{}
		h.Set(c.name, c.value)
		if len(c.more) > 0 {
			h.Set(c.more[0], c.more[1])
		}
		if got := retryAfter(h, now); got != c.want {
			t.Errorf("%s: %s: got %v, want %v", c.name, c.value, got, c.want)
		}
	}
}

// Requests keep the distance that a service asks for.
func TestRate(t *testing.T) {
	r, err := New(Config{Every: map[string]time.Duration{"anubis": 30 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	r.client.http.Transport = trip(func(r *http.Request) (*http.Response, error) { return reply(r, 200, "[]"), nil })
	start := time.Now()
	for range 4 {
		ask(t, r, "anubis")
	}
	if d := time.Since(start); d < 85*time.Millisecond {
		t.Errorf("4 requests in %v", d)
	}
	if l := r.states["virustotal"].limiter.Limit(); l > 1.0/14 {
		t.Errorf("VirusTotal allows 4 requests per minute, the limit is %v per second", l)
	}
}

// A redirect to another site would carry the key there.
func TestRedirects(t *testing.T) {
	var leaked atomic.Bool
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "anubisdb.com":
			return reply(r, 302, "", "Location", "https://www.anubisdb.com/x"), nil
		case "www.anubisdb.com":
			return reply(r, 200, `["a.example.com"]`), nil
		case "dns.projectdiscovery.io":
			return reply(r, 302, "", "Location", "https://evil.test/?a=1"), nil
		}
		leaked.Store(true)
		return reply(r, 200, `{}`), nil
	}), Config{Keys: keysFor("chaos")})
	stats := ask(t, r, "anubis", "chaos")
	if stats[0].State != StateAnswered || stats[1].Error != "the request was refused: redirected to another site" || leaked.Load() {
		t.Errorf("%+v, leaked: %v", stats, leaked.Load())
	}
}

func TestLimitAndTime(t *testing.T) {
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "crt.name" {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		var b strings.Builder
		for i := range 5000 {
			fmt.Fprintf(&b, "https://example.com/%d\n", i)
		}
		return reply(r, 200, b.String()), nil
	}), Config{Keys: &Keys{}, Limit: 100, Timeout: 50 * time.Millisecond})
	found := 0
	stats, err := r.Ask(t.Context(), Question{Domain: "example.com", Names: []string{"wayback", "crtname"}}, func(Finding) error { found++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if stats[0].State != StatePartial || stats[0].Error != "stopped after 100 findings" || found != 100 {
		t.Errorf("%d findings, %+v", found, stats[0])
	}
	if stats[1].State != StateFailed || stats[1].Error != "time limit reached" {
		t.Errorf("%+v", stats[1])
	}
}

// An error of the caller, such as a full disk, ends everything.
func TestAskStops(t *testing.T) {
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) { return reply(r, 200, `["a.example.com"]`), nil }), Config{Keys: &Keys{}})
	full := errors.New("disk full")
	if _, err := r.Ask(t.Context(), Question{Domain: "example.com", Names: []string{"anubis", "shodanct"}}, func(Finding) error { return full }); !errors.Is(err, full) {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.Ask(ctx, Question{Domain: "example.com"}, func(Finding) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// Of hosts that are not in scope, only the name is kept.
func TestOutOfScopeURLs(t *testing.T) {
	r := runner(t, trip(func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, "https://example.com/a\nhttps://other.example.com/b\n"), nil
	}), Config{Keys: &Keys{}})
	var got []string
	_, err := r.Ask(t.Context(), Question{Domain: "example.com", Names: []string{"wayback"}, InScope: func(h string) bool { return h == "example.com" }},
		func(f Finding) error { got = append(got, render(f)); return nil })
	if want := []string{"host example.com", "url https://example.com/a", "host other.example.com"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, want %q (%v)", got, want, err)
	}
}

func TestUsable(t *testing.T) {
	r, err := New(Config{Keys: keysFor("shodan", "censys"), Disabled: []string{"thc", "search"}})
	if err != nil {
		t.Fatal(err)
	}
	names := func(names, tools []string) string {
		list, err := r.Usable(names, tools)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, s := range list {
			out = append(out, s.Name)
		}
		return strings.Join(out, " ")
	}
	all := " " + names(nil, nil) + " "
	for name, want := range map[string]bool{"shodan": true, "censys": true, "crtsh": true, "wayback": true, "urlscan": true, "virustotal": false, "thc": false, "github": false} {
		if strings.Contains(all, " "+name+" ") != want {
			t.Errorf("%s: usable %v, want %v", name, !want, want)
		}
	}
	if got := names(nil, []string{"katana", "urlfinder"}); strings.Contains(got, "wayback") || strings.Contains(got, "commoncrawl") {
		t.Error("the archives are asked twice:", got)
	}
	if got := names([]string{"wayback", "scanners"}, []string{"urlfinder"}); got != "wayback shodan" {
		t.Error(got)
	}
	if got := names([]string{"shodann"}, nil); got != `unknown source "shodann"; see: orca sources list` {
		t.Error(got)
	}
}

func TestText(t *testing.T) {
	for text, want := range map[string]string{
		`{"url":"https:\/\/api.example.com\/v1\/a?b=1\u0026c=2"}`:           "host api.example.com, url https://api.example.com/v1/a?b=1&c=2",
		`<a href="https://example.com/x">(see https://example.com/y).</a>`:  "host example.com, url https://example.com/x, url https://example.com/y",
		"mail.example.com. MX 10; *.dev.example.com:8443":                   "host dev.example.com, host mail.example.com",
		"EXAMPLE.COM, example.community, example.com.br, my-example.com":    "host example.com",
		"u=https%3A%2F%2Fsso.example.com%2Flogin and user@example.com":      "host example.com, host sso.example.com",
		"-bad.example.com ..example.com _dmarc.example.com x.example.com-a": "host _dmarc.example.com, host bad.example.com, host example.com",
	} {
		var got []string
		q := &Query{Domain: "example.com", source: &Source{}, seen: map[string]bool{}, limit: 100, count: func(string) {}, stop: func(error) {},
			emit: func(f Finding) { got = append(got, render(f)) }}
		q.Text(text)
		slices.Sort(got)
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%s\ngot  %s\nwant %s", text, s, want)
		}
	}
}

func TestCustomSources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Key") != "Token k&1" || r.URL.String() != "/find/example.com?k=k%261" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `[{"u":"https://cu.example.com/a"},"db.example.com"]`)
	}))
	defer srv.Close()
	c := CustomSource{Name: "mine", URL: srv.URL + "/find/{domain}?k=${MY_KEY}", Headers: map[string]string{"X-Key": "Token ${MY_KEY}"}}
	cfg := Config{Custom: []CustomSource{c}}
	if !slices.Contains(cfg.Names(), "MY_KEY") || !slices.Contains(cfg.Names(), "SHODAN_API_KEY") {
		t.Error(cfg.Names())
	}
	cfg.Keys = &Keys{}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if list, err := r.Usable([]string{"custom"}, nil); err != nil || len(list) != 0 {
		t.Error("the source is used without its key", list, err)
	}
	cfg.Keys = &Keys{values: map[string]string{"MY_KEY": "k&1"}}
	if r, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if st := ask(t, r, "mine")[0]; st.State != StateAnswered || st.URLs != 1 || st.Hosts != 2 {
		t.Errorf("%+v", st)
	}
	for _, bad := range []CustomSource{
		{Name: "Bad Name", URL: "https://a.test/{domain}"}, {Name: "shodan", URL: "https://a.test/{domain}"}, {Name: "dns", URL: "https://a.test/{domain}"},
		{Name: "x", URL: "https://a.test/"}, {Name: "x", URL: "http://a.test/{domain}"}, {Name: "x", URL: "{domain}"},
	} {
		if _, err := New(Config{Custom: []CustomSource{bad}}); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	for _, bad := range []Config{{Disabled: []string{"nope"}}, {Every: map[string]time.Duration{"nope": 1}}, {Custom: []CustomSource{c, c}}} {
		if _, err := New(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestLoadKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := write("a", "\xef\xbb\xbf# comment\n\nexport A=from-a # note\nB = \"b #1\"\r\nC='c'\nD=\nUNKNOWN=zzz\nE=e#1\n", 0o600)
	b := write("b", "A=from-b\nD=d\nnot a line\nF=\"open\nENV=file\n", 0o600)
	names := []string{"A", "B", "C", "D", "E", "F", "ENV", "NONE"}
	getenv := func(n string) string {
		if n == "ENV" {
			return " env "
		}
		return ""
	}
	k, err := LoadKeys(names, getenv, KeyFile{Path: a, Required: true}, KeyFile{Path: b, Shared: true}, KeyFile{Path: filepath.Join(dir, "none")})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"A": "from-a", "B": "b #1", "C": "c", "D": "d", "E": "e#1", "F": "", "ENV": "env", "NONE": ""} {
		if got := k.Get(name); got != want {
			t.Errorf("%s=%q, want %q", name, got, want)
		}
	}
	if k.Origin("ENV") != "environment" || k.Origin("A") != a || k.Origin("D") != b {
		t.Error(k.origin)
	}
	if len(k.Warnings) != 1 || !strings.Contains(k.Warnings[0], "UNKNOWN") || strings.Contains(k.Warnings[0], "zzz") {
		t.Error(k.Warnings)
	}
	if runtime.GOOS != "windows" {
		open := write("open", "A=1", 0o644)
		if k, err := LoadKeys(names, getenv, KeyFile{Path: open}); err != nil || len(k.Warnings) != 1 || !strings.Contains(k.Warnings[0], "chmod 600") {
			t.Error(k, err)
		}
	}
	for _, f := range []KeyFile{{Path: filepath.Join(dir, "none"), Required: true}, {Path: b}} {
		if _, err := LoadKeys(names, getenv, f); err == nil || strings.Contains(err.Error(), "not a line") {
			t.Error(f, err)
		}
	}
	if (*Keys)(nil).Get("A") != "" {
		t.Error("no keys")
	}
}

// Names, variables and descriptions follow the rules that lists and the key
// file rely on.
func TestRegistry(t *testing.T) {
	vars := map[string]string{}
	for _, s := range All() {
		if !customNameRE.MatchString(s.Name) || s.Title == "" || s.Finds == "" || s.Every <= 0 || s.run == nil || !strings.HasPrefix(s.Site, "https://") || s.Category.Title() == string(s.Category) {
			t.Errorf("%+v is incomplete", *s)
		}
		for _, k := range s.Keys {
			if !envLineRE.MatchString(k.Env+"=") || strings.ToUpper(k.Env) != k.Env || vars[k.Env] != "" {
				t.Errorf("%s: variable %s is invalid or also used by %q", s.Name, k.Env, vars[k.Env])
			}
			vars[k.Env] = s.Name
		}
	}
}
