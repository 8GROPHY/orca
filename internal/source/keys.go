package source

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// Keys holds the credentials of sources. Their values leave this package only
// in requests to the service they belong to.
type Keys struct {
	// Warnings say what is wrong with the key files. They never hold a value.
	Warnings []string

	values map[string]string
	origin map[string]string
}

// Get returns the value of a variable, or "".
func (k *Keys) Get(env string) string {
	if k == nil {
		return ""
	}
	return k.values[env]
}

// Origin says where the value of a variable comes from.
func (k *Keys) Origin(env string) string { return k.origin[env] }

// KeyFile is a file that LoadKeys reads.
type KeyFile struct {
	Path     string
	Required bool // it is an error when the file does not exist
	Shared   bool // other programs may use the file, so unknown names are fine
}

// LoadKeys reads the named variables from the environment and from files. The
// environment wins, then the first file that has a value. Everything else in
// the files is ignored.
func LoadKeys(names []string, getenv func(string) string, files ...KeyFile) (*Keys, error) {
	k := &Keys{values: map[string]string{}, origin: map[string]string{}}
	for _, n := range names {
		if v := strings.TrimSpace(getenv(n)); v != "" {
			k.values[n], k.origin[n] = v, "environment"
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) && !f.Required {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read keys: %w", err)
		}
		vars, err := parseEnv(data, !f.Shared)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		used := false
		for _, v := range vars {
			if !slices.Contains(names, v.name) {
				if !f.Shared {
					k.Warnings = append(k.Warnings, fmt.Sprintf("%s: no source uses the variable %s", f.Path, v.name))
				}
				continue
			}
			used = used || v.value != ""
			if v.value != "" && k.values[v.name] == "" {
				k.values[v.name], k.origin[v.name] = v.value, f.Path
			}
		}
		if info, err := os.Stat(f.Path); err == nil && used && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			k.Warnings = append(k.Warnings, fmt.Sprintf("%s: other users of this computer can read your keys; run: chmod 600 %s", f.Path, f.Path))
		}
	}
	return k, nil
}

type envVar struct{ name, value string }

var envLineRE = regexp.MustCompile(`^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)

// parseEnv reads NAME=value lines. Values may be quoted; a # after a space
// starts a comment. Errors name the line, never its content. Without strict,
// lines that it cannot read are skipped.
func parseEnv(data []byte, strict bool) ([]envVar, error) {
	var out []envVar
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		m := envLineRE.FindStringSubmatch(line)
		if m == nil {
			if !strict {
				continue
			}
			return nil, fmt.Errorf("line %d is not NAME=value", n)
		}
		v := m[2]
		if v != "" && (v[0] == '"' || v[0] == '\'') {
			end := strings.IndexByte(v[1:], v[0])
			if end < 0 {
				if !strict {
					continue
				}
				return nil, fmt.Errorf("line %d has an opening quote without a closing one", n)
			}
			v = v[1 : end+1]
		} else if i := strings.Index(" "+v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:max(i-1, 0)])
		}
		out = append(out, envVar{m[1], v})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read line: %w", err)
	}
	return out, nil
}
