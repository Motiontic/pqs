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
	os.Exit(release.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
