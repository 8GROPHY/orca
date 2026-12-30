package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestRelayReportsFailingArchivesWithoutURLs(t *testing.T) {
	// The upstream plays the operator's proxy, which also proves it is used.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Host {
		case "good.test":
			io.WriteString(w, "https://example.test/a\n")
		case "empty.test":
			http.NotFound(w, r)
		case "cut.test":
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, "partial")
		default:
			http.Error(w, "offline", http.StatusBadGateway)
		}
	}))
	defer upstream.Close()
	relay, err := StartRelay(t.Context(), func(k string) string {
		if k == "HTTP_PROXY" || k == "HTTPS_PROXY" {
			return upstream.URL
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pu, err := url.Parse(relay.URL())
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	for _, u := range []string{"http://good.test/", "http://empty.test/", "http://cut.test/", "http://bad.test/?apikey=SECRET", "http://bad.test/2"} {
		resp, err := c.Get(u)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	answered, warnings := relay.Outcome()
	if want := []string{"bad.test answered HTTP 502", "cut.test broke off its answer"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
	if answered != 3 || strings.Contains(strings.Join(warnings, " "), "SECRET") {
		t.Errorf("answered = %d, warnings = %q", answered, warnings)
	}
}
