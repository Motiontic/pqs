// Command pql-scan is the uc8 build of `pql scan` and `pql cbom` (cli/scan, cli/cbom).
// scripts/ci/build.sh compiles it to usecases/uc8-migration/bin/pql-scan, which scenario.mjs runs
// against the seeded legacy app.
//
//	pql-scan scan [flags] PATH...
//	pql-scan cbom [flags] PATH...
package main

import (
	"fmt"
	"os"

	"github.com/Motiontic/pqs/cli/cbom"
	"github.com/Motiontic/pqs/cli/scan"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "scan":
			os.Exit(scan.Main(os.Args[2:], os.Stdout, os.Stderr))
		case "cbom":
			os.Exit(cbom.Main(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	fmt.Fprintln(os.Stderr, "usage: pql-scan scan|cbom [flags] [PATH...]")
	os.Exit(2)
}
