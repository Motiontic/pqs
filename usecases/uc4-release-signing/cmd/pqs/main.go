// Command pqs is the release pipeline's copy of the pqs command line (cli/), built by
// scripts/ci/build.sh to usecases/uc4-release-signing/bin/pqs so the uc4 installer can run
// `pqs sign --release` inside the Witness sandbox, where cli/ itself is not built.
package main

import (
	"os"

	"github.com/Motiontic/pqs/cli/release"
)

func main() {
	os.Exit(release.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
