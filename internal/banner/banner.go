// Package banner draws the orca that greets everyone who starts ORCA.
//
// The picture is plain ASCII in art.txt. colors.txt has one letter for each
// character of it, which inks explains. To change the picture, edit both.
package banner

import (
	_ "embed" // for the picture
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strings"
)

var (
	//go:embed art.txt
	art string
	//go:embed colors.txt
	colors string
)

const (
	artWidth = 78

	// The lettering in the lower right corner also works alone.
	wordRow, wordColumn = 15, 43

	// The version goes here, if it is short enough.
	versionRow, versionColumn = 21, 70
)

type rgb [3]uint8

// depth is how many colors a terminal shows.
type depth int

const (
	noColor  depth = iota
	palette        // 256 colors
	allColor       // 24 bits
)

// ink is how a character is painted. Without a ground, the water shows.
type ink struct{ text, ground rgb }

var (
	bone    = rgb{233, 238, 238}
	red     = rgb{255, 74, 43}
	ice     = rgb{157, 183, 193}
	skin    = rgb{4, 6, 8}
	flipper = rgb{12, 20, 25}
	mouth   = rgb{74, 13, 8}
	surface = rgb{20, 42, 54} // the water above
	deep    = rgb{5, 8, 11}   // and below
)

var inks = map[byte]ink{
	' ': {},
	'p': {text: rgb{44, 74, 88}}, // paths in the dark
	'l': {text: red},             // the one that ORCA has locked onto
	'b': {ground: skin},
	'r': {text: rgb{109, 140, 154}}, // light along the back
	'R': {rgb{109, 140, 154}, skin},
	'w': {bone, skin},
	'W': {rgb{255, 255, 255}, rgb{68, 82, 88}},
	's': {text: rgb{143, 163, 171}}, // the belly's shadow
	'S': {rgb{143, 163, 171}, skin},
	'c': {rgb{125, 146, 156}, skin}, // scars
	'T': {rgb{170, 44, 30}, skin},   // the tattoo
	'e': {rgb{255, 217, 201}, red},  // the eye, and the tag on the fin
	'E': {red, skin},
	't': {rgb{242, 245, 242}, mouth},
	'm': {ground: mouth},
	'f': {ground: flipper},
	'n': {rgb{80, 100, 108}, flipper},
	'O': {bone, bone}, // the lettering
	'o': {text: bone},
	'v': {text: ice},
}

// Show draws the banner if w is a terminal. Files, pipes and other programs
// get nothing.
func Show(w io.Writer, version string) {
	f, ok := w.(*os.File)
	if !ok {
		return
	}
	width, colored := terminal(f)
	if width == 0 {
		return
	}
	d := noColor
	if colored {
		d = depthOf(os.Getenv, runtime.GOOS)
	}
	io.WriteString(f, draw(width, d, version)) // ORCA works without it too
}

func depthOf(getenv func(string) string, goos string) depth {
	term, colorterm := getenv("TERM"), getenv("COLORTERM")
	switch {
	case getenv("NO_COLOR") != "", term == "dumb", term == "" && goos != "windows":
		return noColor
	case goos == "windows", getenv("WT_SESSION") != "", colorterm == "truecolor", colorterm == "24bit":
		return allColor
	}
	return palette
}

// draw returns the banner for a terminal of this width: the whole picture, the
// lettering alone, or nothing.
func draw(width int, d depth, version string) string {
	rows, paints := strings.Split(strings.TrimSuffix(art, "\n"), "\n"), strings.Split(colors, "\n")
	left := 0
	switch {
	case width >= artWidth:
	case width >= artWidth-wordColumn:
		rows, paints, left = rows[wordRow:], paints[wordRow:], wordColumn
	default:
		return ""
	}
	if strings.Contains(version, ".") { // not for dev or a commit
		version = "v" + version
	}
	var b strings.Builder
	for i, row := range rows {
		text, paint := fmt.Sprintf("%-*s", artWidth, row), fmt.Sprintf("%-*s", artWidth, paints[i])
		if i == len(rows)-1 && len(version) <= artWidth-versionColumn {
			text = fmt.Sprintf("%s%*s", text[:versionColumn], artWidth-versionColumn, version)
			paint = paint[:versionColumn] + strings.Repeat("p", artWidth-versionColumn)
		}
		text, paint = text[left:], paint[left:]
		if d == noColor {
			b.WriteString(strings.TrimRight(text, " ") + "\n")
			continue
		}
		water := mix(surface, deep, math.Pow(float64(i)/float64(len(rows)-1), .7))
		// Fill the line first: at the right edge of a terminal it would erase
		// the last character.
		b.WriteString("\x1b[0;1;" + d.code(48, water) + "m\x1b[K")
		ground, color := water, rgb{}
		for j := range len(text) {
			k := inks[paint[j]]
			if k.ground == (rgb{}) {
				k.ground = water
			}
			if k.ground != ground {
				ground = k.ground
				b.WriteString("\x1b[" + d.code(48, ground) + "m")
			}
			if text[j] != ' ' && k.text != color {
				color = k.text
				b.WriteString("\x1b[" + d.code(38, color) + "m")
			}
			b.WriteByte(text[j])
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}

func mix(a, b rgb, t float64) (c rgb) {
	for i := range c {
		c[i] = uint8(math.Round(float64(a[i]) + (float64(b[i])-float64(a[i]))*t))
	}
	return c
}

// code returns the parameters that select a color, for text (38) or ground (48).
func (d depth) code(layer int, c rgb) string {
	if d == allColor {
		return fmt.Sprintf("%d;2;%d;%d;%d", layer, c[0], c[1], c[2])
	}
	return fmt.Sprintf("%d;5;%d", layer, nearest(c))
}

// nearest returns the closest of the 256 palette colors. Its first 16 are left
// out, because every terminal has its own.
func nearest(c rgb) int {
	steps := [6]int{0, 95, 135, 175, 215, 255}
	best, distance := 0, math.MaxInt
	try := func(n, r, g, b int) {
		r, g, b = r-int(c[0]), g-int(c[1]), b-int(c[2])
		if d := r*r + g*g + b*b; d < distance {
			best, distance = n, d
		}
	}
	for n := range 216 {
		try(16+n, steps[n/36], steps[n/6%6], steps[n%6])
	}
	for n := range 24 {
		try(232+n, 8+10*n, 8+10*n, 8+10*n)
	}
	return best
}
