// Command pql is the PQL command line built into usecases/uc7-agent-tools/bin/pql by `make build`,
// so the uc7 scenario can run `pql audit verify` against the tool server's audit log. It is the same
// code as cli/ (packages/go/cli).
package main

import (
	"os"

	"github.com/Motiontic/pql/packages/go/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
