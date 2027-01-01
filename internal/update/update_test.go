package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// github answers like the parts of GitHub that an update needs.
type github struct {
	t       *testing.T
	mu      sync.Mutex        // between the test and the server
	release string            // tag of the latest release, or ""
	files   map[string][]byte // of the release
	status  map[string]string // of "base...head"
	limited bool
}

const head = "0123456789abcdef0123456789abcdef01234567"

func (g *github) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/repos/"+repository)
	answer := func(v any) {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			g.t.Error(err)
		}
	}
	base, isCompare := strings.CutPrefix(path, "/compare/")
	file, isFile := strings.CutPrefix(path, "/files/")
	switch {
	case g.limited:
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
	case path == "/releases/latest" && g.release != "":
		var assets []asset
		for name, content := range g.files {
			assets = append(assets, asset{name, "http://" + r.Host + "/files/" + name, int64(len(content))})
		}
		answer(map[string]any{"tag_name": g.release, "assets": assets})
	case path == "/commits/main":
		answer(map[string]string{"sha": head})
	case isCompare && g.status[base] != "":
		answer(map[string]string{"status": g.status[base]})
	case isFile && g.files[file] != nil:
		if _, err := w.Write(g.files[file]); err != nil {
			g.t.Error(err)
		}
	default:
		http.NotFound(w, r)
	}
}

// publish makes a release, and then lets spoil change it.
func (g *github) publish(version string, archive []byte, spoil func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.release, g.limited, g.files = "v"+version, false, files(version, archive)
	if spoil != nil {
		spoil()
	}
}

func files(version string, archive []byte) map[string][]byte {
	name := archiveName(version)
	return map[string][]byte{name: archive, "checksums.txt": fmt.Appendf(nil, "%064d  other.zip\n%x  %s\n", 0, sha256.Sum256(archive), name)}
}

// pack makes an archive like those of GoReleaser.
func pack(t *testing.T, program []byte) []byte {
	t.Helper()
	const folder = "orca_1.0.0/"
	var b bytes.Buffer
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	entries := []struct {
		name    string
		content []byte
	}{{folder + "README.md", []byte("read me")}, {folder + programName(), program}}
	if strings.HasSuffix(archiveName("1.0.0"), ".zip") {
		z := zip.NewWriter(&b)
		for _, f := range entries {
			w, err := z.Create(f.name)
			must(err)
			_, err = w.Write(f.content)
			must(err)
		}
		must(z.Close())
	} else {
		z, _ := gzip.NewWriterLevel(&b, gzip.NoCompression)
		w := tar.NewWriter(z)
		for _, f := range entries {
			must(w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.content)), Typeflag: tar.TypeReg}))
			_, err := w.Write(f.content)
			must(err)
		}
		must(w.Close())
		must(z.Close())
	}
	return b.Bytes()
}

// The real program replaces itself while it runs. This is the part that
// differs between the systems.
func TestProgramUpdatesItself(t *testing.T) {
	g := &github{t: t}
	s := httptest.NewServer(g)
	defer s.Close()
	dir := t.TempDir()
	compile := func(version string) []byte {
		t.Helper()
		file := filepath.Join(dir, "build-"+version+".exe")
		flags := "-s -w -X github.com/8GROPHY/orca/internal/cli.Version=" + version + " -X github.com/8GROPHY/orca/internal/update.api=" + s.URL
		if out, err := exec.Command("go", "build", "-buildvcs=false", "-ldflags", flags, "-o", file, "../../cmd/orca").CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	old := compile("1.9.0")
	before, after := pack(t, old), pack(t, compile("1.10.0"))

	home := filepath.Join(dir, "with space")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(home, programName())
	// orca runs the installed program and returns everything that it prints.
	orca := func(ok bool, args ...string) string {
		t.Helper()
		c := exec.Command(exe, args...)
		// A configuration that this version cannot read must not stop an update.
		c.Env = append(os.Environ(), "ORCA_CONFIG="+filepath.Join(home, "missing.yaml"))
		out, err := c.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("orca %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	// holds fails unless the folder has only the program, in this version.
	holds := func(version string) {
		t.Helper()
		if out := orca(true, "--version"); !strings.Contains(out, version) {
			t.Errorf("the program is now %q, want %s", out, version)
		}
		files, err := os.ReadDir(home)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Name() != programName() {
				t.Errorf("%s was left behind", f.Name())
			}
		}
	}
	if err := os.WriteFile(exe, old, 0o755); err != nil {
		t.Fatal(err)
	}

	// Releases that must not be installed.
	archive := archiveName("1.10.0")
	for want, spoil := range map[string]func(){
		"does not have the checksum": func() { g.files[archive] = append(slices.Clone(g.files[archive]), 0) },
		"does not list " + archive:   func() { g.files["checksums.txt"] = []byte("00  other.zip\n") },
		"no checksums.txt":           func() { delete(g.files, "checksums.txt") },
		"calls itself":               func() { g.files = files("1.10.0", before) },
		"does not start":             func() { g.files = files("1.10.0", pack(t, []byte("not a program"))) },
		"which is not a version":     func() { g.release = "nightly" },
		"answered too many requests": func() { g.limited = true },
	} {
		g.publish("1.10.0", after, spoil)
		if out := orca(false, "-update"); !strings.Contains(out, want) || !strings.Contains(out, "nothing was updated") {
			t.Errorf("no %q in %s", want, out)
		}
		holds("1.9.0")
	}

	g.publish("1.10.0", after, nil)
	if out := orca(true, "-update"); !strings.Contains(out, "updated from 1.9.0 to 1.10.0") {
		t.Error(out)
	}
	holds("1.10.0")
	if info, err := os.Stat(exe); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if out := orca(true, "--update"); !strings.Contains(out, "1.10.0 is up to date") {
		t.Error(out)
	}
	g.publish("1.9.0", before, nil)
	if out := orca(true, "--json", "-update"); !strings.Contains(out, `"newer": true`) || !strings.Contains(out, `"updated": false`) {
		t.Error(out)
	}
	holds("1.10.0")
}

func TestCompare(t *testing.T) {
	const old, pseudo = "aaaaaaaaaaaaaaaaaaaa", "0.0.0-20270101150325-c945cfdeea80"
	g := &github{t: t, status: map[string]string{
		"c945cfdeea80...v0.1.0":  "behind",
		"c945cfdeea80..." + head: "ahead",
		old + "...v0.1.0":        "ahead",
		"bbbb...v0.1.0":          "identical",
		"cccc...v0.1.0":          "diverged",
		"v0.1.0..." + head:       "ahead",
		"c945cfdeea80...v0.10.0": "ahead",
	}}
	s := httptest.NewServer(g)
	defer s.Close()
	defer func(a string) { api = a }(api)
	api = s.URL
	for _, c := range []struct {
		version, commit, target string
		want                    int
		problem                 string
	}{
		{"0.1.0", "", "0.1.0", 0, ""},
		{"0.9.0", "", "0.10.0", -1, ""},
		{"0.2.0", old, "0.1.0", 1, ""},
		{"0.2.0-rc.1", "", "0.2.0", -1, ""},
		// Go calls every build of the main branch 0.0.0, also one that is newer
		// than the release. It must not be replaced by older code.
		{pseudo, "", "0.1.0", 1, ""},
		{pseudo + "+dirty", "", "0.10.0", -1, ""},
		{"0.1.0-3-gaaaaaaa", old, "0.1.0", -1, ""},
		{"dev", "bbbb", "0.1.0", 0, ""},
		{"dev", "cccc", "0.1.0", 0, "would drop its changes"},
		{"dev", "dddd", "0.1.0", 0, "would drop its changes"},
		{"dev", "", "0.1.0", 0, "does not know what it was built from"},
		// Without a release, the main branch is the target.
		{pseudo, "", "", -1, ""},
		{"dev", head, "", 0, ""},
		{"0.0.0-20270101150325-" + head[:12], "", "", 0, ""},
		{"0.1.0", "", "", -1, ""},
	} {
		to := target{version: c.target}
		if c.target == "" {
			to.commit = head
		}
		got, err := compare(t.Context(), c.version, c.commit, to)
		if c.problem == "" && (err != nil || got != c.want) || c.problem != "" && (err == nil || !strings.Contains(err.Error(), c.problem)) {
			t.Errorf("%+v: %d, %v", c, got, err)
		}
	}
	if to, err := latest(t.Context()); err != nil || to.ref() != head {
		t.Errorf("without a release: %+v, %v", to, err)
	}
}

// The names have to match those that GoReleaser writes.
func TestArchiveName(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`name_template: '{{ .ProjectName }}_{{ .Version }}_{{ if eq .Os "darwin" }}macos{{ else }}{{ .Os }}{{ end }}_{{ .Arch }}'`,
		"project_name: orca", "binary: orca", "name_template: checksums.txt", "goos: [linux, windows, darwin]", "goarch: [amd64, arm64]",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf(".goreleaser.yaml has no %s; the update looks for %s", want, archiveName("1.0.0"))
		}
	}
}

// Without Go and without a release, the message says what to do.
func TestBuildNeedsGo(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, c := range []struct {
		to   target
		want string
	}{
		{target{commit: head}, "there is no release yet"},
		{target{version: "1.0.0"}, "release 1.0.0 has no file for"},
	} {
		if err := build(t.Context(), c.to, t.TempDir(), io.Discard); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "https://go.dev/dl/") {
			t.Error(err)
		}
	}
}
