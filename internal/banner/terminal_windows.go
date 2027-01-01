package banner

import (
	"os"

	"golang.org/x/sys/windows"
)

// terminal returns the width of the terminal f, or 0 if f is something else,
// and whether it can show colors.
func terminal(f *os.File) (width int, colored bool) {
	h := windows.Handle(f.Fd())
	var info windows.ConsoleScreenBufferInfo
	var mode uint32
	if windows.GetConsoleScreenBufferInfo(h, &info) != nil || windows.GetConsoleMode(h, &mode) != nil {
		return 0, false
	}
	// Consoles before Windows 10 refuse this.
	err := windows.SetConsoleMode(h, mode|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	return int(info.Window.Right-info.Window.Left) + 1, err == nil
}
