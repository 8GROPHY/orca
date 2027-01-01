// Package adapter runs external discovery tools behind one interface.
//
// An Adapter only knows a tool's arguments and output format. Everything that
// is the same for all tools lives in Run and Detect.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

// Mode says whether a tool contacts the target.
type Mode string

// Tool modes.
const (
	Active  Mode = "active"  // sends requests to the target, through the scope proxy
	Passive Mode = "passive" // queries third parties only
)

// Spec describes one execution.
type Spec struct {
	Seed        string   // URL for active tools, hostname for passive ones
	URLs        []string // when set, open all of these on one host instead of Seed
	Depth       int
	Concurrency int
	RatePerSec  int
	Timeout     time.Duration
	JavaScript  bool
	Headless    bool
	ProxyURL    string // scope proxy for active tools, archive relay for passive ones
	WorkDir     string // private temporary directory
	Env         []string

	// Only the tool osint uses these; see source.Question.
	Subdomains bool
	Sources    []string
	Tools      []string
	InScope    func(host string) bool
}

// Finding is one URL reported by a tool, before normalization.
type Finding struct {
	URL    string
	Source string
	Parent string
	// Asset is set instead of URL for a host that an external source knows.
	Asset *model.Asset
}

// Adapter describes one external tool.
type Adapter interface {
	Name() string
	Mode() Mode
	// RequiredFlags are checked against the installed tool's help text.
	RequiredFlags() []string
	VersionArgs() []string
	// ParseVersion extracts the version, or "" when it is not recognized.
	ParseVersion(output string) string
	// Validate rejects specs the tool cannot handle.
	Validate(spec Spec) error
	// Command returns the arguments. It may write files into spec.WorkDir.
	Command(spec Spec) ([]string, error)
	// Parse converts one output line. Recognized lines that carry no URL
	// return nothing; unrecognized ones return an error.
	Parse(line []byte) ([]Finding, error)
}

// WarningParser is implemented by adapters whose tool reports partial
// failures on standard error while still exiting successfully.
type WarningParser interface {
	// ParseWarning returns a short warning, or "" for other lines.
	ParseWarning(line string) string
}

// IsToolTraffic reports requests a tool makes for its own purposes, which are
// blocked like any other but are not discoveries. Katana asks its proxy for
// http://burpsuite/ to find out whether it is Burp Suite.
func IsToolTraffic(tool, host string) bool { return tool == "katana" && host == "burpsuite" }

var registry = map[string]Adapter{}

func register(a Adapter) { registry[a.Name()] = a }

// Builtin is the name of ORCA itself. It stands for addresses that ORCA reads
// from pages, and for the few requests that it sends without a crawler.
const Builtin = "orca"

// IsActive reports whether a tool contacts the target.
func IsActive(tool string) bool {
	a, ok := registry[tool]
	return tool == Builtin || ok && a.Mode() == Active
}

// Get returns a registered adapter.
func Get(name string) (Adapter, error) {
	if a, ok := registry[name]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("unknown tool %q (available: %s)", name, strings.Join(Names(), ", "))
}

// Names lists registered tools.
func Names() []string { return slices.Sorted(maps.Keys(registry)) }

// ErrPermanent marks failures that a retry cannot fix.
var ErrPermanent = errors.New("not retryable")

// Permanent marks err as ErrPermanent without changing its text.
func Permanent(err error) error { return permanent{err} }

type permanent struct{ error }

func (p permanent) Unwrap() []error { return []error{p.error, ErrPermanent} }

// Info describes an installed tool.
type Info struct {
	Name    string   `json:"name"`
	Mode    Mode     `json:"mode"`
	Path    string   `json:"path,omitempty"`
	Version string   `json:"version,omitempty"`
	Missing []string `json:"missing_flags,omitempty"`
}

var helpFlagRE = regexp.MustCompile(`(?m)(?:^|[\s,])--?([a-zA-Z][a-zA-Z0-9-]*)`)

// Detect locates a tool, reads its version and verifies the flags ORCA uses.
func Detect(ctx context.Context, a Adapter, path string) (Info, error) {
	info := Info{Name: a.Name(), Mode: a.Mode()}
	if path == "" {
		path = a.Name()
	}
	found, err := exec.LookPath(path)
	if err != nil {
		return info, Permanent(fmt.Errorf("%s was not found; install it, set tools.%s.path in the configuration, or leave it out with --tools", a.Name(), a.Name()))
	}
	info.Path = found
	query := func(args ...string) (string, error) {
		qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(qctx, found, args...)
		cmd.Env = baseEnv()
		out, err := cmd.CombinedOutput()
		if qctx.Err() != nil {
			return "", fmt.Errorf("%s did not answer %v: %w", a.Name(), args, qctx.Err())
		}
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) { // help often exits non-zero
			return "", fmt.Errorf("run %s: %w", found, err)
		}
		return string(out), nil
	}
	out, err := query(a.VersionArgs()...)
	if err != nil {
		return info, err
	}
	info.Version = a.ParseVersion(out)
	help, err := query("-h")
	if err != nil {
		return info, err
	}
	have := map[string]bool{}
	for _, m := range helpFlagRE.FindAllStringSubmatch(help, -1) {
		have[m[1]] = true
	}
	for _, f := range a.RequiredFlags() {
		if !have[f] {
			info.Missing = append(info.Missing, f)
		}
	}
	if len(info.Missing) > 0 {
		return info, Permanent(fmt.Errorf("%s at %s lacks options that ORCA needs (%s); install the version named in the README", a.Name(), found, strings.Join(info.Missing, ", ")))
	}
	return info, nil
}

// baseEnv passes only what tools need, so unrelated secrets in ORCA's own
// environment never reach them.
func baseEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "SystemRoot", "USERPROFILE", "APPDATA", "LOCALAPPDATA"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
