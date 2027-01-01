package export

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/target"
	"github.com/8GROPHY/orca/internal/urlx"
)

func TestAssetFiles(t *testing.T) {
	s, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "orca.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.CreateProgram(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	u, err := urlx.Parse("https://old.example.com/a")
	if err != nil {
		t.Fatal(err)
	}
	accepted := func(host, kind string) model.Target {
		return model.Target{Original: host, Kind: kind, Value: host, Host: host, Accepted: true}
	}
	j := model.Job{ID: "run-20270101-120000", ProgramID: p.ID, State: model.JobPending, Profile: "quick", Settings: []byte("{}"), CreatedAt: time.UnixMilli(1000)}
	err = s.CreateJob(t.Context(), &j, []model.Target{accepted("www.example.com", "host"), accepted("shop.example.com", "host"), accepted("example.org", "host"),
		accepted("new.example.com", target.KindDiscovered)},
		[]model.Task{{Tool: "osint", Seed: "example.com"}, {Tool: "katana", Seed: "https://shop.example.com/"}},
		model.Batch{Discoveries: []model.Discovery{{URL: u, Tool: "osint", Source: "wayback", Seen: time.UnixMilli(5000)}}, Assets: []model.Asset{
			{Host: "api.example.com", Source: "crtsh", InScope: true},
			{Host: "api.example.com", Address: "192.0.2.1", Port: 443, Detail: "nginx", Source: "shodan", InScope: true},
			{Host: "admin.example.com", Source: "crtsh", Reason: "excluded by admin.example.com"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AcquireJob(t.Context(), j.Seq, "me", time.Minute); err != nil {
		t.Fatal(err)
	}
	task, _, err := s.ClaimTask(t.Context(), j.Seq, "osint")
	if err != nil {
		t.Fatal(err)
	}
	task.State = model.TaskCompleted
	if err := s.FinishTask(t.Context(), *task, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if j, err = s.Job(t.Context(), j.ID); err != nil {
		t.Fatal(err)
	}
	for _, layout := range []string{"tree", "flat"} {
		dir, err := Write(t.Context(), s, j, Options{Dir: t.TempDir(), Layout: layout, Formats: Formats})
		if err != nil {
			t.Fatal(err)
		}
		if got := read(t, dir, "subdomains.txt"); got != "api.example.com\nold.example.com\n" {
			t.Errorf("subdomains.txt:\n%s", got)
		}
		want := "# host\taddress\tport\tsources\tdetail\nadmin.example.com\t\t\tcrtsh\t(out of scope)\napi.example.com\t\t\tcrtsh\napi.example.com\t192.0.2.1\t443\tshodan\tnginx\n"
		if got := read(t, dir, "assets.txt"); got != want {
			t.Errorf("assets.txt:\n%s", got)
		}
		if got := read(t, dir, "assets.csv"); !strings.Contains(got, "api.example.com,192.0.2.1,443,nginx,shodan,true,\n") {
			t.Errorf("assets.csv:\n%s", got)
		}
		if got := read(t, dir, "assets.jsonl"); !strings.Contains(got, `{"host":"api.example.com","address":"192.0.2.1","port":443,"detail":"nginx","in_scope":true,"sources":["shodan"]}`) {
			t.Errorf("assets.jsonl:\n%s", got)
		}
		if got := read(t, dir, "summary.txt"); !strings.Contains(got, "Known hosts   2 in scope, 1 out of scope; 1 services with a port\n") {
			t.Errorf("summary.txt:\n%s", got)
		}
	}
	// A filter for a domain applies, one for URLs leaves no room for hosts.
	o := Options{Dir: t.TempDir(), Layout: "flat", Formats: []string{"txt"}}
	o.Filter.Host = "old.example.com"
	dir, err := Write(t.Context(), s, j, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "subdomains.txt") + read(t, dir, "assets.txt"); got != "old.example.com\n# host\taddress\tport\tsources\tdetail\n" {
		t.Errorf("one host:\n%s", got)
	}
	o.Dir, o.Filter.Host, o.Filter.Tool = t.TempDir(), "", "osint"
	if dir, err = Write(t.Context(), s, j, o); err != nil {
		t.Fatal(err)
	}
	if got := files(t, dir); slices.Contains(got, "assets.txt") {
		t.Errorf("files %q", got)
	}

	hosts, err := Hosts(t.Context(), s, j)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range hosts {
		got = append(got, h.Host+" "+h.Status)
	}
	if !slices.Equal(got, []string{"example.org skipped", "new.example.com archives_only", "shop.example.com unfinished", "www.example.com archives_only"}) {
		t.Errorf("hosts %q", got)
	}
}
