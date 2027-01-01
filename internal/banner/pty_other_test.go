//go:build !darwin

package banner

import (
	"os"
	"testing"
)

func openTerminal(t *testing.T) *os.File {
	t.Helper()
	path := "/dev/ptmx"
	if os.PathSeparator == '\\' {
		path = "CONOUT$"
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	return f
}
