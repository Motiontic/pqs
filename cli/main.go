// Command pqs is the PQS command line: keys, seal, open, sign and verify (L03). Later loops add
// their commands (scan, cbom) beside it. The logic lives in packages/go/cli.
//
//	go build -o bin/pqs .
package main

import (
	"os"

	"github.com/Motiontic/pqs/cli/cbom"
	"github.com/Motiontic/pqs/cli/scan"
	"github.com/Motiontic/pqs/packages/go/cli"
)

func main() {
	// L10: pqs scan and pqs cbom (cli/scan, cli/cbom).
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "scan":
			os.Exit(scan.Main(os.Args[2:], os.Stdout, os.Stderr))
		case "cbom":
			os.Exit(cbom.Main(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
