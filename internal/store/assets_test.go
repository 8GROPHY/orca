package store

import (
	"reflect"
	"slices"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
)

func TestAssets(t *testing.T) {
	s, _ := open(t)
	j := newJob(t, s)
	in := func(a model.Asset) model.Asset { a.InScope = true; return a }
	b := model.Batch{Discoveries: []model.Discovery{disc(t, "https://www.example.com/a", "katana", "", 5), disc(t, "https://old.example.com/a", "urlfinder", "", 5)},
		Assets: []model.Asset{
			in(model.Asset{Host: "api.example.com", Source: "crtsh"}),
			in(model.Asset{Host: "api.example.com", Source: "shodan"}),
			in(model.Asset{Host: "api.example.com", Address: "192.0.2.1", Port: 443, Detail: "nginx", Source: "shodan"}),
			in(model.Asset{Host: "api.example.com", Address: "192.0.2.1", Port: 443, Detail: "HTTP 200", Source: "fofa"}),
			in(model.Asset{Host: "api.example.com", Address: "192.0.2.1", Port: 443, Detail: "nginx", Source: "censys"}),
			in(model.Asset{Host: "www.example.com", Source: "crtsh"}),
			in(model.Asset{Host: "a.example.org", Source: "crtsh"}),
			{Host: "admin.example.com", Source: "crtsh", Reason: "excluded"},
		}}
	ingestAll(t, s, j, b, b) // a repeated task brings the same again
	list := func(f Filter) (out []model.Asset) {
		if err := s.EachAsset(t.Context(), j.Seq, f, func(a model.Asset) error { out = append(out, a); return nil }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := list(Filter{})
	if len(all) != 5 || all[0].Host != "a.example.org" || all[1].Host != "admin.example.com" || all[1].InScope || all[1].Reason != "excluded" {
		t.Fatalf("assets %+v", all)
	}
	if a := all[2]; a.Address != "" || !slices.Equal(a.Sources, []string{"crtsh", "shodan"}) {
		t.Errorf("name %+v", a)
	}
	want := model.Asset{Host: "api.example.com", Address: "192.0.2.1", Port: 443, Detail: "HTTP 200; nginx", InScope: true, Source: "censys", Sources: []string{"censys", "fofa", "shodan"}}
	if a := all[3]; !reflect.DeepEqual(a, want) {
		t.Errorf("service %+v", a)
	}
	if got := list(Filter{Domain: "example.org"}); len(got) != 1 || got[0].Host != "a.example.org" {
		t.Errorf("one domain: %+v", got)
	}
	if got := list(Filter{Host: "api.example.com"}); len(got) != 2 {
		t.Errorf("one host: %+v", got)
	}
	st, err := s.Stats(t.Context(), j.Seq)
	if err != nil || st.Names != 4 || st.NamesOut != 1 || st.Services != 1 || st.Hosts != 2 {
		t.Errorf("stats %+v, %v", st, err)
	}
	// Seen by a crawler, then by how many sources know a host.
	hosts, err := s.CandidateHosts(t.Context(), j.Seq, []string{"katana"})
	if err != nil || !slices.Equal(hosts, []string{"www.example.com", "api.example.com", "a.example.org", "old.example.com"}) {
		t.Errorf("candidates %q, %v", hosts, err)
	}
}
