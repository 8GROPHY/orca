//go:build !unix

package adapter

import (
	"os"
	"os/exec"
)

func isolate(*exec.Cmd) {}

func signalGroup(cmd *exec.Cmd, _ bool) { _ = cmd.Process.Kill() }

func maxRSS(*os.ProcessState) int64 { return 0 }
