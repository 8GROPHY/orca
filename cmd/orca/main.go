// Command orca is a reconnaissance and attack surface intelligence engine for
// authorized security assessments.
package main

import (
	"os"

	"github.com/8GROPHY/orca/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
