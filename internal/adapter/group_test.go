package adapter

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The test binary plays the tool and a program that the tool starts, because
// that works the same on every system.
func TestMain(m *testing.M) {
	beat := os.Getenv("ORCA_TEST_BEAT")
	switch os.Getenv("ORCA_TEST_ROLE") {
	case "tool":
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "ORCA_TEST_ROLE=child")
		child.Stdout = os.Stdout // keeps the output of the tool open
		if err := child.Start(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		for !exists(beat) {
			time.Sleep(10 * time.Millisecond)
		}
		fmt.Println(`{"url":"https://e.test/1"}`)
		if os.Getenv("ORCA_TEST_EXIT") != "" {
			os.Exit(0)
		}
		time.Sleep(time.Minute)
	case "child":
		for range 600 {
			f, err := os.OpenFile(beat, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				os.Exit(1)
			}
			_, _ = f.WriteString("x")
			_ = f.Close()
			time.Sleep(50 * time.Millisecond)
		}
	default:
		os.Exit(m.Run())
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// selfTool reads the output of the test binary like that of urlfinder.
type selfTool struct{ Adapter }

func (selfTool) Command(Spec) ([]string, error) { return nil, nil }

// Crawlers start browsers. Stopping a crawler must not leave them running.
func TestStoppingAToolStopsWhatItStarted(t *testing.T) {
	inner, err := Get("urlfinder")
	if err != nil {
		t.Fatal(err)
	}
	enough := errors.New("enough")
	for _, c := range []struct {
		name, exit string
		timeout    time.Duration
		emit       error
	}{
		{"timeout", "", 3 * time.Second, nil},
		{"error", "", time.Minute, enough},
		{"tool ends first", "1", 3 * time.Second, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			beat := filepath.Join(t.TempDir(), "beat")
			s := Spec{Seed: "e.test", Timeout: c.timeout, WorkDir: t.TempDir(),
				Env: []string{"ORCA_TEST_ROLE=tool", "ORCA_TEST_BEAT=" + beat, "ORCA_TEST_EXIT=" + c.exit}}
			start := time.Now()
			res, err := Run(t.Context(), selfTool{inner}, os.Args[0], s, func(Finding) error { return c.emit })
			if !errors.Is(err, c.emit) || res.Findings != 1 || res.TimedOut != (c.emit == nil) {
				t.Errorf("%+v %v", res, err)
			}
			if d := time.Since(start); d > 12*time.Second {
				t.Errorf("took %v", d)
			}
			size := func() int64 {
				fi, err := os.Stat(beat)
				if err != nil {
					t.Fatal(err)
				}
				return fi.Size()
			}
			time.Sleep(200 * time.Millisecond)
			before := size()
			time.Sleep(500 * time.Millisecond)
			if after := size(); after != before {
				t.Errorf("a program started by the tool still runs (%d, then %d)", before, after)
			}
		})
	}
}
