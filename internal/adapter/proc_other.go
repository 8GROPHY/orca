//go:build !unix && !windows

package adapter

import (
	"os"
	"os/exec"
)

func isolate(*exec.Cmd) {}

type group struct{ cmd *exec.Cmd }

func newGroup(cmd *exec.Cmd) *group { return &group{cmd} }

func (g *group) stop(bool) { _ = g.cmd.Process.Kill() }

func (g *group) close() {}

func maxRSS(*os.ProcessState) int64 { return 0 }
