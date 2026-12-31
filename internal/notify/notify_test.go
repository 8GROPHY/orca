package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/8GROPHY/orca/internal/config"
)

func TestNew(t *testing.T) {
	env := func(name string) string {
		return map[string]string{"HOOK": "https://hooks.slack.com/services/T0/B0/secret"}[name]
	}
	for _, c := range []struct {
		url, format, want, fails string
	}{
		{"", "", "", ""},
		{"${HOOK}", "", Slack, ""},
		{"${HOOK}", JSON, JSON, ""},
		{"https://discord.com/api/webhooks/1/secret", "", Discord, ""},
		{"https://ptb.discord.com/api/webhooks/1/secret", "", Discord, ""},
		{"https://discord.com/api/webhooks/1/secret/slack", "", Slack, ""},
		{"https://notdiscord.com/hook", "", JSON, ""},
		{"http://127.0.0.1:9000/hook", "", JSON, ""},
		{"${MISSING}", "", "", "environment variable ${MISSING} is not set"},
		{"http://example.com/secret", "", "", "https://"},
		{"secret", "", "", "not a web address"},
		{"https://example.com/%zz/secret", "", "", "not a web address"},
		{"https://example.com/secret", "teams", "", "notify.format"},
	} {
		w, err := New(config.Notify{URL: c.url, Format: c.format}, env)
		switch {
		case c.fails != "":
			if err == nil || !strings.Contains(err.Error(), c.fails) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s: %v", c.url, err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.url, err)
		case (w == nil) != (c.want == "") || w != nil && w.format != c.want:
			t.Errorf("%s: %+v", c.url, w)
		}
	}
}

// service is a webhook that answers with the given codes, one after another.
func service(t *testing.T, format string, codes ...int) (*Webhook, *[]map[string]any) {
	t.Helper()
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		var m map[string]any
		if err != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(b, &m) != nil {
			t.Errorf("%s %s %v", r.Method, b, err)
		}
		got = append(got, m)
		code := codes[min(len(got), len(codes))-1]
		if code == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	w, err := New(config.Notify{URL: srv.URL + "/secret", Format: format}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	w.pause = time.Millisecond
	return w, &got
}

func TestFormats(t *testing.T) {
	m := Message{Title: "acme <changed>", Lines: []string{"New: https://a.test/?a=1&b=2", "@everyone *x*"}, Data: map[string]int{"n": 1}}
	w, got := service(t, Slack, 200)
	if err := w.Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if g := (*got)[0]; g["text"] != "*acme &lt;changed&gt;*\nNew: https://a.test/?a=1&amp;b=2\n@everyone *x*" || g["unfurl_links"] != false {
		t.Errorf("slack %v", g)
	}
	w, got = service(t, Discord, 204)
	if err := w.Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if g := (*got)[0]; g["content"] != "**acme <changed>**\nNew: https://a.test/?a=1&b=2\n@everyone \\*x\\*" || g["flags"] != 4.0 || g["allowed_mentions"] == nil {
		t.Errorf("discord %v", g)
	}
	w, got = service(t, "", 200)
	if err := w.Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if g := (*got)[0]; g["title"] != "acme <changed>" || len(g["lines"].([]any)) != 2 || g["data"] == nil {
		t.Errorf("json %v", g)
	}
}

func TestLongMessages(t *testing.T) {
	var lines []string
	for range 200 {
		lines = append(lines, "New: https://a.test/"+strings.Repeat("ä", 60))
	}
	w, got := service(t, Discord, 204)
	if err := w.Send(t.Context(), Message{Title: "many", Lines: lines}); err != nil {
		t.Fatal(err)
	}
	text := (*got)[0]["content"].(string)
	if n := utf8.RuneCountInString(text); n > maxDiscord || n < maxDiscord/2 || !strings.HasSuffix(text, " more lines") {
		t.Errorf("%d characters, ending in %q", n, text[max(0, len(text)-40):])
	}
}

func TestFailures(t *testing.T) {
	for _, c := range []struct {
		codes []int
		calls int
		fails string
	}{
		{[]int{500, 429, 200}, 3, ""},
		{[]int{503}, attempts, "503"},
		{[]int{404}, 1, "404 Not Found"},
		{[]int{302}, 1, "302"}, // not followed
	} {
		w, got := service(t, "", c.codes...)
		err := w.Send(t.Context(), Message{Title: "x"})
		if len(*got) != c.calls || (err == nil) != (c.fails == "") || err != nil && (!strings.Contains(err.Error(), c.fails) || strings.Contains(err.Error(), "secret")) {
			t.Errorf("%v: %d calls, %v", c.codes, len(*got), err)
		}
	}
	w, err := New(config.Notify{URL: "http://127.0.0.1:1/secret"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.pause = time.Millisecond
	if err := w.Send(t.Context(), Message{}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("nothing listens: %v", err)
	}
}
