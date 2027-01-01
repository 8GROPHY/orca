//go:build unix

package banner

import (
	"os"

	"golang.org/x/sys/unix"
)

// terminal returns the width of the terminal f, or 0 if f is something else,
// and whether it can show colors.
func terminal(f *os.File) (width int, colored bool) {
	size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	if size.Col == 0 { // not known, as in some containers
		return 80, true
	}
	return int(size.Col), true
}
