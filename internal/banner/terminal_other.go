//go:build !unix && !windows

package banner

import "os"

func terminal(*os.File) (width int, colored bool) { return 0, false }
