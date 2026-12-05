package audit

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

const cliUsage = `Usage:
  pql audit verify -k PUBLIC_SIGN_KEYSET (--length N --head HEX | --unanchored) [LOG]

Checks a pql-audit/v0 log (JSON Lines; LOG defaults to stdin). Prints "ok <entries> <head>" and
exits 0, or prints "bad entry <index>: <reason>" for the first bad entry and exits 1.
--length and --head are the anchor kept elsewhere (the writer's entry count and last hash); with
them a truncated or rolled-back log is detected. They are required unless --unanchored says
explicitly to verify without them (then a log cut after any entry still verifies); --unanchored
cannot be combined with --length or --head.
Exit status: 0 ok, 1 bad log / keyset / I/O, 2 usage error.
`

// RunCLI runs "pql audit ARGS" and returns the exit code (0 ok, 1 failed, 2 usage).
func RunCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usageErr := func(msg string) int {
		fmt.Fprintf(stderr, "pql: audit: %s\n%s", msg, cliUsage)
		return 2
	}
	if len(args) == 0 {
		return usageErr("want a subcommand")
	}
	if args[0] != "verify" {
		if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
			fmt.Fprint(stderr, cliUsage)
			return 0
		}
		return usageErr(fmt.Sprintf("unknown subcommand %q", args[0]))
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ksPath := fs.String("k", "", "public sign keyset")
	fs.StringVar(ksPath, "keyset", "", "public sign keyset")
	length := fs.Int("length", 0, "expected entry count")
	head := fs.String("head", "", "expected hash of the last entry")
	unanchored := fs.Bool("unanchored", false, "verify without an anchor (truncation is not detected)")
	// Flags may come before or after LOG.
	var pos []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			return usageErr(err.Error())
		}
		after := fs.Args()
		if n := len(rest) - len(after); n > 0 && rest[n-1] == "--" { // everything after "--" is positional
			pos = append(pos, after...)
			break
		}
		if len(after) == 0 {
			break
		}
		pos = append(pos, after[0])
		rest = after[1:]
	}
	if len(pos) > 1 {
		return usageErr("at most one LOG")
	}
	if *ksPath == "" {
		return usageErr("-k KEYSET is required")
	}
	if *length < 0 || (*head != "" && !hex64RE.MatchString(*head)) {
		return usageErr("--length must be >= 0 and --head 64 lowercase hex characters")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !*unanchored && (!set["length"] || !set["head"]) {
		return usageErr("--length and --head are required (or --unanchored to skip the truncation check)")
	}
	if *unanchored && (set["length"] || set["head"]) {
		return usageErr("--unanchored cannot be combined with --length or --head")
	}
	ks, err := keyset.LoadFile(*ksPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if ks.Purpose != keyset.Sign {
		fmt.Fprintf(stderr, "pql: audit: -k must be a sign keyset, not %q\n", ks.Purpose)
		return 1
	}
	var log []byte
	if len(pos) == 0 || pos[0] == "-" {
		log, err = readLog(stdin)
	} else {
		var f *os.File
		if f, err = os.Open(pos[0]); err == nil {
			log, err = readLog(f)
			f.Close()
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "pql: %v\n", err)
		return 1
	}
	r := Verify(ks, log, Anchor{Length: *length, Head: *head, Unanchored: *unanchored})
	if !r.OK {
		fmt.Fprintf(stdout, "bad entry %d: %s\n", r.FirstBad, r.Reason)
		return 1
	}
	fmt.Fprintf(stdout, "ok %d %s\n", r.Entries, r.Head)
	return 0
}

// readLog reads a JSON Lines log line by line and fails as soon as one line is longer than
// pql.MaxAuditLineBytes, so a line over the limit is never read whole (spec/limits.md).
func readLog(r io.Reader) ([]byte, error) {
	br := bufio.NewReaderSize(r, pql.MaxAuditLineBytes+1) // a full line plus its "\n"
	var log []byte
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, fmt.Errorf("audit: log line longer than %d bytes", pql.MaxAuditLineBytes)
		}
		log = append(log, line...)
		if errors.Is(err, io.EOF) {
			return log, nil
		}
		if err != nil {
			return nil, err
		}
	}
}
