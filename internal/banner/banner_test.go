package banner

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPictureAndColorsMatch(t *testing.T) {
	rows, paints := strings.Split(art, "\n"), strings.Split(colors, "\n")
	if len(rows) != len(paints) || len(rows) != versionRow+2 {
		t.Fatalf("%d rows, %d rows of colors", len(rows), len(paints))
	}
	for i, row := range rows {
		if len(row) > artWidth || len(paints[i]) > artWidth {
			t.Errorf("row %d is too wide", i)
		}
		for j, c := range []byte(row) {
			if c < ' ' || c > '~' {
				t.Errorf("row %d, column %d: %q is not printable ASCII", i, j, c)
			}
			if c != ' ' && (j >= len(paints[i]) || inks[paints[i][j]].text == rgb{}) {
				t.Errorf("row %d, column %d: %q has no color", i, j, c)
			}
		}
		for j, c := range []byte(paints[i]) {
			if _, ok := inks[c]; !ok {
				t.Errorf("row %d, column %d: unknown color %q", i, j, c)
			}
		}
	}
}

func TestDraw(t *testing.T) {
	escape := regexp.MustCompile("\x1b\\[[0-9;]*[mK]")
	for _, tc := range []struct{ width, rows, columns int }{
		{200, 22, 78}, {80, 22, 78}, {78, 22, 78}, {77, 7, 35}, {35, 7, 35}, {34, 0, 0},
	} {
		plain := draw(tc.width, noColor, "0.2.0")
		if strings.Contains(plain, "\x1b") || strings.Contains(plain, " \n") {
			t.Errorf("width %d: escape sequence or trailing space without colors", tc.width)
		}
		if n := strings.Count(plain, "\n"); n != tc.rows {
			t.Errorf("width %d: %d rows, want %d", tc.width, n, tc.rows)
		}
		if tc.rows > 0 && (!strings.Contains(plain, "Stay in scope.") || !strings.HasSuffix(plain, " v0.2.0\n")) {
			t.Errorf("width %d: wrong last line:\n%s", tc.width, plain)
		}
		for _, d := range []depth{palette, allColor} {
			text := escape.ReplaceAllString(draw(tc.width, d, "0.2.0"), "")
			for line := range strings.Lines(text) {
				if len(line) != tc.columns+1 {
					t.Errorf("width %d: a line has %d characters, want %d", tc.width, len(line)-1, tc.columns)
				}
			}
			if regexp.MustCompile(" +\n").ReplaceAllString(text, "\n") != plain {
				t.Errorf("width %d: colors change the picture", tc.width)
			}
		}
	}
	if s := draw(80, noColor, "dev"); !strings.HasSuffix(s, " dev\n") {
		t.Errorf("wrong version:\n%s", s)
	}
	if s := draw(80, noColor, "0.0.0-20270101120000-b68821b12345"); !strings.HasSuffix(s, "Stay in scope.\n") {
		t.Errorf("a long version does not fit, but is there:\n%s", s)
	}
}

func TestDepth(t *testing.T) {
	for _, tc := range []struct {
		goos string
		env  map[string]string
		want depth
	}{
		{"linux", map[string]string{"TERM": "xterm-256color"}, palette},
		{"linux", map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"}, allColor},
		{"linux", map[string]string{"TERM": "xterm-256color", "WT_SESSION": "id"}, allColor},
		{"linux", map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"}, noColor},
		{"linux", map[string]string{"TERM": "dumb"}, noColor},
		{"linux", nil, noColor},
		{"windows", nil, allColor},
		{"windows", map[string]string{"NO_COLOR": "1"}, noColor},
	} {
		if got := depthOf(func(name string) string { return tc.env[name] }, tc.goos); got != tc.want {
			t.Errorf("%s %v: got %d, want %d", tc.goos, tc.env, got, tc.want)
		}
	}
}

func TestNearest(t *testing.T) {
	for c, want := range map[rgb]int{{0, 0, 0}: 16, {255, 255, 255}: 231, {255, 0, 0}: 196, {8, 8, 8}: 232, {238, 238, 238}: 255} {
		if got := nearest(c); got != want {
			t.Errorf("%v: got %d, want %d", c, got, want)
		}
	}
}

func TestShowOnlyOnTerminals(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	Show(f, "0.2.0")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	Show(w, "0.2.0")
	w.Close()
	if info, err := f.Stat(); err != nil || info.Size() != 0 {
		t.Errorf("wrote the banner to a file (%v)", err)
	}
	if n, _ := r.Read(make([]byte, 1)); n != 0 {
		t.Error("wrote the banner to a pipe")
	}
}

// Every system has a way to open a terminal without a person in front of it.
func TestTerminal(t *testing.T) {
	path := "/dev/ptmx"
	if os.PathSeparator == '\\' {
		path = "CONOUT$"
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	if width, colored := terminal(f); width == 0 || !colored {
		t.Errorf("width %d, colors %t", width, colored)
	}
}
