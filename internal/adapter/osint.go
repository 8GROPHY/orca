package adapter

import (
	"errors"
	"fmt"
	"strings"

	"github.com/8GROPHY/orca/internal/urlx"
)

// OSINT is the name of the tool that asks external data sources, see package
// source. It is a part of ORCA, so there is no program to find or to start.
const OSINT = "osint"

func init() { register(osint{}) }

type osint struct{}

func (osint) Name() string               { return OSINT }
func (osint) Mode() Mode                 { return Passive }
func (osint) RequiredFlags() []string    { return nil }
func (osint) VersionArgs() []string      { return nil }
func (osint) ParseVersion(string) string { return "" }

// Validate accepts public names only: what an internal host is called is
// nobody else's business, and no source could know it.
func (osint) Validate(s Spec) error {
	if s.Seed == "" || strings.ContainsAny(s.Seed, ":/, ") || urlx.IsIP(s.Seed) || !urlx.IsPublic(s.Seed) {
		return fmt.Errorf("external sources need a public domain name, got %q", s.Seed)
	}
	return nil
}

var errBuiltin = errors.New("osint is not a program")

func (osint) Command(Spec) ([]string, error)  { return nil, errBuiltin }
func (osint) Parse([]byte) ([]Finding, error) { return nil, errBuiltin }
