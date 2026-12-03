// Command pqs is the PQS command line: keys, seal, open, sign and verify (L03). Later loops add
// their commands (scan, cbom) beside it. The logic lives in packages/go/cli.
//
//	go build -o bin/pqs .
package main

import (
	"os"

	"github.com/Motiontic/pqs/packages/go/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
