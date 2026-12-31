#!/bin/sh
# Collects the licenses of every module linked into a released binary.
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C CGO_ENABLED=0
go mod download

modules() {
	for os in linux windows darwin; do
		for arch in amd64 arm64; do
			GOOS=$os GOARCH=$arch go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/orca
		done
	done | sort -u
}
line="================================================================"
list=$(modules)
{
	echo "ORCA's binaries include the Go standard library and the modules below."
	echo "Katana, GoSpider and URLFinder are separate programs and not included."
	echo "$list" | while read -r path version dir; do
		printf '\n%s\n%s %s\n\n' "$line" "$path" "$version"
		cat "$dir"/LICENSE*
		if [ -f "$dir/NOTICE" ]; then cat "$dir/NOTICE"; fi
	done
	printf '\n%s\nGo standard library\n\n' "$line"
	cat "$(go env GOROOT)/LICENSE"
} >THIRD_PARTY_LICENSES.txt
