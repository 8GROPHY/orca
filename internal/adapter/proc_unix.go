//go:build unix

package adapter

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// isolate starts the tool in its own process group, so that its children can
// be stopped with it and a terminal Ctrl-C reaches only ORCA.
func isolate(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// group is the process group of the tool.
type group struct{ id int }

func newGroup(cmd *exec.Cmd) *group { return &group{cmd.Process.Pid} }

// stop asks the programs of the group to end, or ends them.
func (g *group) stop(kill bool) {
	sig := syscall.SIGTERM
	if kill {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-g.id, sig) // ESRCH: the group is already gone
}

// close ends what is left of the group once the tool has exited.
func (g *group) close() { g.stop(true) }

func maxRSS(ps *os.ProcessState) int64 {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss) / 1024
	}
	return int64(ru.Maxrss)
}
