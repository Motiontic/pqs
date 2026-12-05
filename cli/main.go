// Command pql is the PQL command line: keys, seal, open, sign and verify (L03), plus release
// signing, `sign --release` / `verify --release` (L07, cli/release), and `scan` / `cbom` (L10,
// cli/scan and cli/cbom). The logic lives in packages/go/cli, cli/release, cli/scan and cli/cbom.
//
//	go build -o bin/pql .
package main

import (
	"fmt"
	"os"

	"github.com/Motiontic/pqs/cli/cbom"
	"github.com/Motiontic/pqs/cli/release"
	"github.com/Motiontic/pqs/cli/scan"
)

// version is stamped by scripts/release-cli.sh (-ldflags "-X main.version=0.1.0").
var version = "dev"

// moreUsage lists the commands dispatched here, before release.Main prints the base usage.
const moreUsage = `
Inventory (find quantum-vulnerable crypto; see docs/migration.md):
  pql scan [--format text|json] [-o OUT] [--exclude NAME]... [--fail-on-vulnerable] [PATH...]
  pql cbom [--from SCAN.json] [--name NAME] [-o OUT] [--exclude NAME]... [PATH...]
                                           CycloneDX 1.7 cryptography bill of materials
  pql scan -h, pql cbom -h                 details
  pql version
`

func main() {
	// L10: pql scan and pql cbom (cli/scan, cli/cbom).
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-version":
			fmt.Println("pql " + version)
			os.Exit(0)
		case "scan":
			os.Exit(scan.Main(os.Args[2:], os.Stdout, os.Stderr))
		case "cbom":
			os.Exit(cbom.Main(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	code := release.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if len(os.Args) == 1 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Fprint(os.Stderr, moreUsage)
	}
	os.Exit(code)
}
