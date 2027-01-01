// Package update replaces the program file of ORCA with the newest one.
//
// The newest ORCA is the latest published release. As long as there is none,
// it is the current state of the main branch, which needs Go to build. Nothing
// is replaced before the new program has started and named its version.
package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	repository = "8GROPHY/orca"
	branch     = "main"
	command    = "github.com/8GROPHY/orca/cmd/orca"

	// Site is the address of the project.
	Site = "https://github.com/" + repository

	maxAnswer  = 4 << 20   // of the API
	maxArchive = 200 << 20 // a release has 7 MB
	maxProgram = 500 << 20
)

// api is a variable so that the tests can build an ORCA that asks a local
// server instead. Nothing changes it at run time.
var api = "https://api.github.com"

// Result says what an update did.
type Result struct {
	From    string `json:"from"`    // version before
	Latest  string `json:"latest"`  // release, or version or commit of the main branch
	Release bool   `json:"release"` // Latest is a release
	Newer   bool   `json:"newer"`   // this ORCA was newer than Latest
	Updated bool   `json:"updated"`
	Path    string `json:"path"` // the program file
}

// target is what an update installs.
type target struct {
	version string // of a release, without v
	commit  string // of the main branch, if there is no release
	assets  []asset
}

type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// ref is the name that Git and Go know the target by.
func (t target) ref() string {
	if t.commit != "" {
		return t.commit
	}
	return "v" + t.version
}

// Run updates the running program. version and commit say what it was built
// from, as far as it knows. Progress goes to log.
func Run(ctx context.Context, version, commit string, log io.Writer) (Result, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe) // replace the program, not a link to it
	}
	if err != nil {
		return Result{}, fmt.Errorf("find the program file of ORCA: %w", err)
	}
	t, err := latest(ctx)
	if err != nil {
		return Result{}, err
	}
	res := Result{From: version, Latest: t.version, Release: t.commit == "", Path: exe}
	if !res.Release {
		res.Latest = short(t.commit)
	}
	order, err := compare(ctx, version, commit, t)
	if err != nil || order >= 0 {
		res.Newer = order > 0
		return res, err
	}

	// Beside the program, the new file is on the same disk and can take its
	// place in one step. It also shows at once whether the folder is writable.
	dir, err := os.MkdirTemp(filepath.Dir(exe), ".orca-update-")
	if errors.Is(err, fs.ErrPermission) {
		advice := "run it again as sudo " + exe + " --update"
		if runtime.GOOS == "windows" {
			advice = "run it again in a terminal that you open as administrator"
		}
		return res, fmt.Errorf("no permission to replace %s; %s", exe, advice)
	}
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dir)
	next := filepath.Join(dir, programName())
	archive, sums := t.find(archiveName(t.version)), t.find("checksums.txt")
	if t.commit == "" && archive != nil {
		if sums == nil {
			return res, fmt.Errorf("release %s has no checksums.txt, so its files cannot be checked", t.version)
		}
		fmt.Fprintf(log, "Downloading %s (%.1f MB)\n", archive.Name, float64(archive.Size)/1e6)
		err = download(ctx, *archive, *sums, next)
	} else {
		err = build(ctx, t, dir, log)
	}
	if err != nil {
		return res, err
	}
	info, err := os.Stat(exe)
	if err != nil {
		return res, err
	}
	if err := os.Chmod(next, info.Mode().Perm()); err != nil {
		return res, err
	}
	started, err := start(ctx, next)
	if err != nil {
		return res, fmt.Errorf("the new ORCA does not start, so the old one stays: %w", err)
	}
	if !strings.Contains(started, res.Latest) {
		return res, fmt.Errorf("the new ORCA calls itself %q instead of %s, so the old one stays", started, res.Latest)
	}
	if !res.Release {
		res.Latest = started
	}
	if err := replace(exe, next); err != nil {
		return res, err
	}
	res.Updated = true
	return res, nil
}

// latest asks GitHub for the newest release, or for the newest commit if no
// release has been published. GitHub does not count drafts and pre-releases.
func latest(ctx context.Context) (target, error) {
	var r struct {
		Tag    string  `json:"tag_name"`
		Assets []asset `json:"assets"`
	}
	err := ask(ctx, "/releases/latest", &r)
	if err == nil {
		if !semver.IsValid(r.Tag) {
			return target{}, fmt.Errorf("the latest release has the name %q, which is not a version", r.Tag)
		}
		return target{version: strings.TrimPrefix(r.Tag, "v"), assets: r.Assets}, nil
	}
	if !errors.Is(err, errNotFound) {
		return target{}, err
	}
	var c struct{ SHA string }
	if err := ask(ctx, "/commits/"+branch+"?per_page=1&page=2", &c); err != nil {
		return target{}, err
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(c.SHA) {
		return target{}, fmt.Errorf("GitHub names %q as the newest commit", c.SHA)
	}
	return target{commit: c.SHA}, nil
}

// numbered are the versions that releases get. Others, such as
// 0.1.0-3-gc945cfd of git describe or the 0.0.0-… that Go makes up, say
// nothing about the order.
var numbered = regexp.MustCompile(`^\d+\.\d+\.\d+(-(alpha|beta|rc)[.\d]*)?$`)

// compare returns -1 if this ORCA is older than the target, 0 if it is the
// same and 1 if it is newer.
func compare(ctx context.Context, version, commit string, t target) (int, error) {
	if t.commit == "" && numbered.MatchString(version) {
		return semver.Compare("v"+version, "v"+t.version), nil
	}
	if commit == "" && module.IsPseudoVersion("v"+version) {
		commit, _ = module.PseudoVersionRev("v" + version)
	}
	if commit == "" && numbered.MatchString(version) {
		commit = "v" + version // its tag
	}
	if commit == "" {
		return 0, fmt.Errorf("this ORCA (%s) does not know what it was built from; install it again as %s/blob/main/docs/manual/install.md describes", version, Site)
	}
	if t.commit != "" && strings.HasPrefix(t.commit, commit) {
		return 0, nil
	}
	// Without a page, GitHub sends all differences too.
	var d struct{ Status string }
	err := ask(ctx, "/compare/"+commit+"..."+t.ref()+"?per_page=1&page=2", &d)
	switch {
	case err != nil && !errors.Is(err, errNotFound):
		return 0, err
	case d.Status == "ahead":
		return -1, nil
	case d.Status == "identical":
		return 0, nil
	case d.Status == "behind":
		return 1, nil
	}
	return 0, fmt.Errorf("this ORCA was built from commit %s, which %s does not contain; an update would drop its changes", short(commit), branch)
}

func short(commit string) string { return commit[:min(len(commit), 12)] }

func (t target) find(name string) *asset {
	for i, a := range t.assets {
		if a.Name == name {
			return &t.assets[i]
		}
	}
	return nil
}

func programName() string {
	if runtime.GOOS == "windows" {
		return "orca.exe"
	}
	return "orca"
}

// archiveName is the name that .goreleaser.yaml gives the archive for this
// system.
func archiveName(version string) string {
	system, ext := runtime.GOOS, "tar.gz"
	switch system {
	case "darwin":
		system = "macos"
	case "windows":
		ext = "zip"
	}
	return fmt.Sprintf("orca_%s_%s_%s.%s", version, system, runtime.GOARCH, ext)
}

// download writes the program from a release archive to file, if the archive
// has the checksum that the release states.
func download(ctx context.Context, archive, sums asset, file string) error {
	list, err := fetch(ctx, sums.URL, maxAnswer)
	if err != nil {
		return err
	}
	want := ""
	for line := range strings.Lines(string(list)) {
		if f := strings.Fields(line); len(f) == 2 && f[1] == archive.Name {
			want = f[0]
		}
	}
	if want == "" {
		return fmt.Errorf("checksums.txt does not list %s", archive.Name)
	}
	content, err := fetch(ctx, archive.URL, maxArchive)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(content); !strings.EqualFold(want, hex.EncodeToString(got[:])) {
		return fmt.Errorf("%s does not have the checksum of the release, so it was not installed", archive.Name)
	}
	program, err := open(content, strings.HasSuffix(archive.Name, ".zip"))
	if err != nil {
		return fmt.Errorf("read %s: %w", archive.Name, err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(program, maxProgram+1))
	if err == nil && n > maxProgram {
		err = errors.New("the program is too large")
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// open finds the program in an archive.
func open(archive []byte, isZip bool) (io.Reader, error) {
	if isZip {
		z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if path.Base(f.Name) == programName() && f.Mode().IsRegular() {
				return f.Open()
			}
		}
		return nil, fmt.Errorf("it has no %s", programName())
	}
	z, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("it has no %s", programName())
		}
		if err != nil {
			return nil, err
		}
		if path.Base(h.Name) == programName() && h.Typeflag == tar.TypeReg {
			return r, nil
		}
	}
}

// build lets Go download the source code, check it and put the program into
// dir.
func build(ctx context.Context, t target, dir string, log io.Writer) error {
	tool, err := exec.LookPath("go")
	if err != nil {
		reason := "there is no release yet, and only Go can build the current state of " + branch
		if t.commit == "" {
			reason = fmt.Sprintf("release %s has no file for %s/%s, and only Go can build it", t.version, runtime.GOOS, runtime.GOARCH)
		}
		return fmt.Errorf("%s; install Go from https://go.dev/dl/ and try again", reason)
	}
	name := "release " + t.version
	if t.commit != "" {
		name = "commit " + short(t.commit) + " of " + branch + ", because there is no release yet"
	}
	fmt.Fprintf(log, "Building %s. This can take a few minutes.\n", name)
	c := exec.CommandContext(ctx, tool, "install", "-trimpath", "-ldflags=-s -w", command+"@"+t.ref())
	c.Dir, c.Stdout, c.Stderr, c.WaitDelay = dir, log, log, 10*time.Second
	// The program has to run here, whatever the user builds for otherwise.
	c.Env = append(os.Environ(), "GOBIN="+dir, "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if err := c.Run(); err != nil {
		return fmt.Errorf("go install failed: %w", err)
	}
	return nil
}

// start runs the new program and returns the version that it prints.
func start(ctx context.Context, file string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, file, "--version").Output()
	return strings.TrimPrefix(strings.TrimSpace(string(out)), "orca "), err
}

// replace puts next in the place of exe. Windows does not overwrite a program
// that is running, but lets it be renamed.
func replace(exe, next string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(next, exe)
	}
	old := leftover(exe)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("move the old ORCA away; if another one is still running, end it first: %w", err)
	}
	if err := os.Rename(next, exe); err != nil {
		return errors.Join(err, os.Rename(old, exe))
	}
	return nil
}

func leftover(exe string) string {
	return filepath.Join(filepath.Dir(exe), "."+filepath.Base(exe)+".old")
}

// Cleanup removes the old program that an update on Windows could not delete,
// because it was still running.
func Cleanup() {
	if runtime.GOOS != "windows" {
		return
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			_ = os.Remove(leftover(exe)) // usually there is none
		}
	}
}

var errNotFound = errors.New("not found")

func ask(ctx context.Context, path string, answer any) error {
	b, err := fetch(ctx, api+"/repos/"+repository+path, maxAnswer)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, answer); err != nil {
		return fmt.Errorf("unexpected answer of GitHub: %w", err)
	}
	return nil
}

var client = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: t, Timeout: 15 * time.Minute}
}()

func fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "orca")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", url, errNotFound)
	case resp.Header.Get("X-RateLimit-Remaining") == "0" && resp.StatusCode != http.StatusOK:
		when := "later"
		if s, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			when = "after " + time.Unix(s, 0).Format("15:04")
		}
		return nil, fmt.Errorf("GitHub has answered too many requests from your address; try again %s", when)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: the answer is too large", url)
	}
	return b, nil
}
