package adapter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

const (
	maxLineBytes = 1 << 20
	stderrTail   = 4 << 10
	killGrace    = 5 * time.Second
)

// Result describes a finished execution.
type Result struct {
	Lines, Findings, Unparsed int64
	TimedOut                  bool
	CPU                       time.Duration
	MaxRSSKBytes              int64
	// Warnings are partial failures the tool reported, without duplicates.
	Warnings []string
	// Sources is what the external sources did, for the tool osint.
	Sources []model.SourceStats
}

const maxWarnings = 10

// Run executes a tool and streams its findings to emit in output order. A
// slow emit slows the tool down through the pipe, which bounds memory use.
// Findings emitted before an error remain valid.
func Run(ctx context.Context, a Adapter, path string, spec Spec, emit func(Finding) error) (Result, error) {
	var res Result
	if err := a.Validate(spec); err != nil {
		return res, Permanent(err)
	}
	args, err := a.Command(spec)
	if err != nil {
		return res, err
	}
	cmd := exec.Command(path, args...) // no shell: args reach the tool verbatim
	cmd.Dir = spec.WorkDir
	cmd.Env = append(baseEnv(), spec.Env...)
	tail := &tailBuffer{}
	if w, ok := a.(WarningParser); ok {
		tail.warning = w.ParseWarning
	}
	cmd.Stderr = tail
	cmd.WaitDelay = killGrace
	isolate(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return res, err
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return res, Permanent(fmt.Errorf("start %s: %w", a.Name(), err))
		}
		return res, fmt.Errorf("start %s: %w", a.Name(), err)
	}

	tool := newGroup(cmd)
	tctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	exited := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		select {
		case <-exited:
			return
		case <-tctx.Done():
		}
		tool.stop(false)
		select {
		case <-exited:
			return
		case <-time.After(killGrace):
		}
		tool.stop(true)
		select {
		case <-exited:
		case <-time.After(killGrace):
			_ = stdout.Close() // held open by a program that left the group
		}
	})

	readErr := readLines(stdout, func(line []byte, tooLong bool) error {
		if len(line) == 0 && !tooLong {
			return nil
		}
		res.Lines++
		if tooLong {
			res.Unparsed++
			return nil
		}
		fs, err := a.Parse(line)
		if err != nil {
			res.Unparsed++
			return nil // counted and reported in the task statistics
		}
		for _, f := range fs {
			res.Findings++
			if err := emit(f); err != nil {
				return err
			}
		}
		return nil
	})
	if readErr != nil {
		cancel() // stop the tool; nobody is reading its output anymore
	}
	waitErr := cmd.Wait()
	close(exited)
	wg.Wait()
	tool.close() // such as headless browsers
	res.Warnings = tail.warnings
	if ps := cmd.ProcessState; ps != nil {
		res.CPU = ps.UserTime() + ps.SystemTime()
		res.MaxRSSKBytes = maxRSS(ps)
	}
	switch {
	case ctx.Err() != nil:
		return res, ctx.Err()
	case errors.Is(tctx.Err(), context.DeadlineExceeded):
		res.TimedOut = true
		return res, nil
	case readErr != nil:
		return res, readErr
	case waitErr != nil:
		return res, fmt.Errorf("%s: %w%s", a.Name(), waitErr, tail)
	}
	return res, nil
}

func readLines(r io.Reader, fn func(line []byte, tooLong bool) error) error {
	br := bufio.NewReaderSize(r, maxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		tooLong := errors.Is(err, bufio.ErrBufferFull)
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		if tooLong {
			line = nil
		}
		for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
			line = line[:len(line)-1]
		}
		if ferr := fn(line, tooLong); ferr != nil {
			return ferr
		}
		if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// tailBuffer keeps the last bytes written to it and collects warnings.
type tailBuffer struct {
	mu       sync.Mutex
	b        []byte
	line     []byte
	warning  func(line string) string
	warnings []string
}

func (t *tailBuffer) scan(p []byte) {
	for _, c := range p {
		if c != '\n' {
			if len(t.line) < stderrTail {
				t.line = append(t.line, c)
			}
			continue
		}
		w := printable(t.warning(string(t.line)))
		t.line = t.line[:0]
		if w != "" && len(t.warnings) < maxWarnings && !slices.Contains(t.warnings, w) {
			t.warnings = append(t.warnings, w)
		}
	}
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.warning != nil {
		t.scan(p)
	}
	t.b = append(t.b, p...)
	if len(t.b) > stderrTail {
		t.b = append(t.b[:0], t.b[len(t.b)-stderrTail:]...)
	}
	return len(p), nil
}

// String returns the last non-empty line without control characters.
func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(t.b)), "\n")
	last := printable(lines[len(lines)-1])
	if last == "" {
		return ""
	}
	return ": " + last
}
