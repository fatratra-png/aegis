#!/usr/bin/env bash
# Every check a change must pass. CI runs this same script.
set -euo pipefail
cd "$(dirname "$0")/.."

staticcheck=honnef.co/go/tools/cmd/staticcheck@v0.8.2
govulncheck=golang.org/x/vuln/cmd/govulncheck@v1.11.0

echo "== format"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
	echo "Run gofmt -w on:" "$unformatted" >&2
	exit 1
fi

echo "== vet"
go vet ./...

echo "== staticcheck"
go run "$staticcheck" ./...

echo "== test"
go test -race ./...

for os in linux darwin windows; do
	echo "== build and network imports: $os"
	CGO_ENABLED=0 GOOS=$os go build ./...
	# Covers our own packages and their tests, not dependencies.
	imports=$(GOOS=$os go list -f '{{$p := .ImportPath}}{{range .Imports}}{{$p}} {{.}}
{{end}}{{range .TestImports}}{{$p}} {{.}}
{{end}}{{range .XTestImports}}{{$p}} {{.}}
{{end}}' ./...)
	if grep -E ' net(/http(/.*)?)?$' <<<"$imports"; then
		echo "Aegis must not use the network: remove the imports above." >&2
		exit 1
	fi
done

echo "== govulncheck"
go run "$govulncheck" ./...

echo "All checks passed."
