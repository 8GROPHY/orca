package target

import (
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	in := "\ufeffExample.com\r\n# comment\n\nhttps://API.example.com:443/v1?x=1\nbücher.example\n" +
		`{"url":"https://example.com/from-export","tools":["katana"]}` + "\n{\"host\":\"h.example.com\"}\n" +
		"example.com:8443\nexample.com/path\n*.example.com\n{bad\n" + strings.Repeat("a", 70000) + "\n2001:db8::1\nexample.com\n" +
		"hosts.example.com\tno_answer\t0\tconnection refused"
	ts, err := Read(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "https://api.example.com/v1?x=1", "xn--bcher-kva.example", "https://example.com/from-export",
		"h.example.com", "", "", "", "", "", "2001:db8::1", "example.com", "hosts.example.com"}
	if len(ts) != len(want) {
		t.Fatalf("got %d targets: %+v", len(ts), ts)
	}
	for i, w := range want {
		if ts[i].Value != w || (w == "") != (ts[i].Kind == KindInvalid) {
			t.Errorf("target %d = %+v, want %q", i, ts[i], w)
		}
	}
	if ts[0].Original != "Example.com" {
		t.Errorf("original = %q", ts[0].Original)
	}
	if got := Dedup(ts); len(got) != len(ts)-1 {
		t.Errorf("dedup kept %d of %d", len(got), len(ts))
	}
}
