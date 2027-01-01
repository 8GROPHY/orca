package source

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the list of sources into .env.example and README.md")

const (
	listStart = "<!-- sources: written by go test ./internal/source -run TestDocuments -update -->\n"
	listEnd   = "<!-- end of sources -->"
)

// The key template and the list in the README name every source.
func TestDocuments(t *testing.T) {
	r, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	free, err := r.Usable(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	counts := fmt.Sprintf("%d sources in all. %d of them work without a key", len(r.Sources()), len(free))
	for path, want := range map[string]func(string) string{
		"../../.env.example": func(string) string { return Template(r.Sources()) },
		"../../README.md": func(old string) string {
			before, rest, ok := strings.Cut(old, listStart)
			_, after, ok2 := strings.Cut(rest, listEnd)
			if !ok || !ok2 {
				t.Fatal("README.md has no place for the list of sources")
			}
			return before + listStart + Table(r.Sources()) + listEnd + after
		},
	} {
		b, err := os.ReadFile(path)
		if strings.HasSuffix(path, "README.md") && !strings.Contains(string(b), counts) {
			t.Errorf("README.md does not say %q", counts)
		}
		if err != nil && !*update {
			t.Fatal(err)
		}
		got := strings.ReplaceAll(string(b), "\r\n", "\n")
		text := want(got)
		if got == text {
			continue
		}
		if !*update {
			t.Errorf("%s does not match the sources; run: go test ./internal/source -run TestDocuments -update", path)
		} else if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A template is no place for a key.
	vars, err := parseEnv([]byte(Template(r.Sources())), true)
	if err != nil || len(vars) == 0 {
		t.Errorf("the template has %d variables, %v", len(vars), err)
	}
	for _, v := range vars {
		if v.value != "" {
			t.Errorf("the template has a value for %s", v.name)
		}
	}
}
