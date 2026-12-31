// Package assets makes ORCA's emblem available to the program. The artwork is
// drawn by the scripts in source/.
package assets

import _ "embed" // for the emblem

// Emblem is the emblem as an SVG document.
//
//go:embed emblem.svg
var Emblem []byte
