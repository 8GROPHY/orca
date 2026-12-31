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

func TestReadFormats(t *testing.T) {
	const bad = "invalid"
	for _, c := range []struct{ name, in, want string }{
		{"ORCA urls.json", "[\n{\"url\":\"https://e.test/a\",\"host\":\"e.test\"},\n{\"url\":\"https://e.test/b,c\"}\n]\n", "https://e.test/a https://e.test/b,c"},
		{"empty array", "[]\n", ""},
		{"compact array", `[{"host":"a.test"},{"host":"b.test"},{"x":1},7]`, "a.test b.test invalid invalid"},
		{"array of names", "\ufeff\n [\"a.test\",\r\n\"https://b.test/\"]", "a.test https://b.test/"},
		{"ORCA urls.csv", "url,scheme,host\nhttps://e.test/a,https,e.test\n\"https://e.test/b,c\",https,e.test\n", "https://e.test/a https://e.test/b,c"},
		{"ORCA hosts.csv", "host,status,urls,detail\r\na.test,ok,3,\r\n,ok,0,\r\n*.b.test,ok,1,x\r\n", "a.test invalid invalid"},
		{"CSV of another tool", "timestamp,\"Input\",port\n1,a.test,443\n2\n", "a.test invalid"},
		{"no CSV", "https://e.test/a,url,host\nhttps://e.test/b\n", "https://e.test/a,url,host https://e.test/b"},
		{"IPv6 first", "[2001:db8::1]\na.test\n", "2001:db8::1 a.test"},
	} {
		ts, err := Read(strings.NewReader(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		var got []string
		for _, x := range ts {
			if x.Kind == KindInvalid {
				x.Value = bad
			}
			got = append(got, x.Value)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: got %q, want %q", c.name, s, c.want)
		}
	}
	if ts, err := Read(strings.NewReader(`["a.test", "b.te`)); err == nil || len(ts) != 1 {
		t.Errorf("a file that was cut off: %v %v", ts, err)
	}
}
