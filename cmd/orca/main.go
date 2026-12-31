// Command orca is a reconnaissance and attack surface intelligence engine for
// authorized security assessments.
package main

import (
	"os"
	"runtime/debug"

	"github.com/8GROPHY/orca/internal/cli"
)

func main() {
	// Collect garbage twice as often as Go does by default. Large runs then need
	// a quarter less memory, for about a fifth more CPU time.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
