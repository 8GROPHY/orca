package export

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/mine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// shop is a run with what a crawl of a small API finds.
func shop(t *testing.T) *intel.Reader {
	t.Helper()
	s, j := dataset(t, model.JobCompleted,
		"https://api.shop.test/v1/users/4711?expand=cart", "https://api.shop.test/v1/users/4712?expand=cart&page=2", "https://api.shop.test/v1/users/export",
		"https://api.shop.test/login?token=c2VjcmV0c2VjcmV0", "https://api.shop.test/static/logo.png", "https://api.shop.test/static/app.js", "https://www.shop.test/about")
	observe(t, s, j, "https://api.shop.test/v1/users/export", 403)
	page, err := urlx.Parse("https://api.shop.test/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ingest(t.Context(), j.Seq, j.ProgramID, model.Batch{
		Observations: []model.Observation{{URL: page, Method: "GET", Status: 200}},
		Contents: []model.Content{{URL: page, Method: "GET", Status: 200, State: model.ContentRead, Routes: []model.Route{
			{Method: "POST", Target: "https://api.shop.test/v1/users/export", Host: "api.shop.test", Params: []string{"format", "since"}, Source: mine.FromScript, Line: 3},
			{Method: "DELETE", Target: "https://api.shop.test/v1/users/{userId}/cards/{cardId}", Host: "api.shop.test", Params: []string{}, Source: mine.FromScript, Line: 9},
			{Method: "GET", Target: "{API}/v2/reports", Params: []string{"year"}, Source: mine.FromScript, Line: 11},
			{Method: "MUTATION", Target: "PayOrder", Params: []string{"input"}, Source: mine.FromGraphQL, Line: 12},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	return &intel.Reader{Store: s, Job: j}
}

func filtered(in *intel.Reader, f intel.Filter) *intel.Reader {
	return &intel.Reader{Store: in.Store, Job: in.Job, Filter: f}
}

func TestURLs(t *testing.T) {
	in := shop(t)
	for name, c := range map[string]struct {
		f    intel.Filter
		o    URLOptions
		want string
	}{
		"filter": {intel.Filter{Param: "page"}, URLOptions{},
			"https://api.shop.test/v1/users/4712?expand=cart&page=2\n"},
		"redacted": {intel.Filter{Match: "LOGIN"}, URLOptions{}, "https://api.shop.test/login?token=REDACTED\n"},
		"secrets":  {intel.Filter{Match: "login"}, URLOptions{IncludeSecrets: true}, "https://api.shop.test/login?token=c2VjcmV0c2VjcmV0\n"},
		"endpoints": {intel.Filter{Statuses: []string{"4xx"}}, URLOptions{Endpoints: true},
			"https://api.shop.test/v1/users/export\n"},
	} {
		var out strings.Builder
		if err := URLs(t.Context(), filtered(in, c.f), c.o, &out); err != nil || out.String() != c.want {
			t.Errorf("%s: %q %v", name, out.String(), err)
		}
	}
	var out strings.Builder
	if err := URLs(t.Context(), filtered(in, intel.Filter{Statuses: []string{"403"}}), URLOptions{Endpoints: true, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var e Endpoint
	if err := json.Unmarshal([]byte(out.String()), &e); err != nil || !slices.Equal(e.CodeMethods, []string{"POST"}) || !slices.Equal(e.Params, []string{"format", "since"}) || e.Score <= 0 || len(e.Reasons) == 0 {
		t.Errorf("%+v %v", e, err)
	}
}

func TestTopEndpoints(t *testing.T) {
	top, err := Top(t.Context(), shop(t), 2)
	if err != nil || len(top) != 2 || top[0].Score < top[1].Score {
		t.Fatalf("%+v %v", top, err)
	}
	for _, e := range top {
		sum := 0
		for _, r := range e.Reasons {
			sum += r.Points
		}
		if sum != e.Score {
			t.Errorf("the reasons of %s add up to %d, not %d", e.Endpoint, sum, e.Score)
		}
	}
}

func TestWordlist(t *testing.T) {
	in := shop(t)
	for kind, want := range map[string]string{
		"words":  "users v1 about app.js cards export login reports static v2",
		"paths":  "/about /login /static/app.js /v1/users/4711 /v1/users/4712 /v1/users/export",
		"params": "expand format page since token year",
	} {
		if got, err := Wordlist(t.Context(), in, kind); err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %q %v", kind, got, err)
		}
	}
	if got, err := Wordlist(t.Context(), filtered(in, intel.Filter{Filter: store.Filter{Host: "www.shop.test"}}), "words"); err != nil || strings.Join(got, " ") != "about" {
		t.Errorf("one host: %q %v", got, err)
	}
}

func TestOpenAPI(t *testing.T) {
	in := shop(t)
	var many *ManyHostsError
	if _, err := OpenAPI(t.Context(), in); !errors.As(err, &many) || len(many.Hosts) != 2 {
		t.Errorf("two hosts: %v", err)
	}
	doc, err := OpenAPI(t.Context(), filtered(in, intel.Filter{Filter: store.Filter{Host: "api.shop.test"}}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Servers []apiServer
		Paths   map[string]map[string]apiOperation
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	var ops []string
	for path, methods := range got.Paths {
		for method, op := range methods {
			line := method + " " + path
			for _, p := range op.Parameters {
				line += " " + p.In + ":" + p.Name
			}
			if op.RequestBody != nil {
				for name := range op.RequestBody.Content["application/json"]["schema"].Properties {
					line += " body:" + name
				}
			}
			if len(op.Responses) == 0 {
				t.Errorf("%s has no responses, which the format demands", line)
			}
			words := strings.Fields(line)
			slices.Sort(words[2:])
			ops = append(ops, strings.Join(words, " "))
		}
	}
	slices.Sort(ops)
	want := []string{
		"delete /v1/users/{userId}/cards/{cardId} path:cardId path:userId",
		"get /login query:token",
		"get /v1/users/export",
		"get /v1/users/{id} path:id query:expand query:page",
		"post /v1/users/export body:format body:since",
	}
	if !slices.Equal(ops, want) || len(got.Servers) != 1 || got.Servers[0].URL != "https://api.shop.test" {
		t.Errorf("servers %v, operations\n%s", got.Servers, strings.Join(ops, "\n"))
	}
	if strings.Contains(string(b), "c2VjcmV0") {
		t.Error("the description holds a secret")
	}
	if r := got.Paths["/v1/users/export"]["get"].Responses; r["403"] == nil {
		t.Errorf("responses %v", r)
	}
}

func TestVariables(t *testing.T) {
	for in, want := range map[string]string{
		"/users/12/orders/34":        "/users/{id}/orders/{id2}",
		"/u/{id}/7":                  "/u/{id}/{id2}",
		"/files/{name}.{ext}/{name}": "/files/{name}.{ext}/{name2}",
		"/a/{b":                      "/a/{b",
		"/":                          "/",
	} {
		if got := variables(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
