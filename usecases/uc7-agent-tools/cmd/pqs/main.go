// Command pqs is the PQS command line built into usecases/uc7-agent-tools/bin/pqs by `make build`,
// so the uc7 scenario can run `pqs audit verify` against the tool server's audit log. It is the same
// code as cli/ (packages/go/cli).
package main

import (
	"os"

	"github.com/Motiontic/pqs/packages/go/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
