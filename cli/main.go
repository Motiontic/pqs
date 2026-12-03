// Command pqs is the PQS command line: keys, seal, open, sign and verify (L03), plus release
// signing, `sign --release` / `verify --release` (L07, cli/release). Later loops add their commands
// (scan, cbom) beside it. The logic lives in packages/go/cli and cli/release.
//
//	go build -o bin/pqs .
package main

import (
	"os"

	"github.com/Motiontic/pqs/cli/release"
)

func main() {
	os.Exit(release.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
