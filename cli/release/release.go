// Package release adds release signing to the pql command line (L07):
//
//	pql sign   --release -k KEYSET FILE [-o FILE.pqlsig] [--force]
//	pql verify --release -k KEYSET FILE [--sig FILE.pqlsig]
//
// A .pqlsig is a detached PQL signature (spec/envelope.md section 5: a PQLG composite
// ML-DSA-65 + Ed25519 signature over the file's exact bytes) in its text form, "pqlg." ||
// base64url(signature) and a newline. Any PQL SDK verifies it with sign.verify(file, sig, keyset).
//
// Main handles these two forms and passes every other command to packages/go/cli unchanged, so the
// shared command table needs no edit.
package release

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/cli"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/sign"
)

// Ext is the file extension of a detached release signature.
const Ext = ".pqlsig"

// Usage documents the release forms; it is printed after the base pql usage.
const Usage = `
Release signing (detached FILE.pqlsig, text form of a PQLG signature over FILE's bytes):
  pql sign   --release -k KEYSET FILE [-o SIG] [--force]   SIG defaults to FILE.pqlsig
  pql verify --release -k KEYSET FILE [--sig SIG]          prints "ok" or fails with exit 1
`

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

// Main runs the pql command line with release signing and returns the exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		code := cli.Main(args, stdin, stdout, stderr)
		fmt.Fprint(stderr, Usage)
		return code
	}
	if len(args) == 0 || (args[0] != "sign" && args[0] != "verify") || !hasRelease(args[1:]) {
		return cli.Main(args, stdin, stdout, stderr)
	}
	var err error
	if args[0] == "sign" {
		err = signRelease(args[1:], stdout)
	} else {
		err = verifyRelease(args[1:], stdout)
	}
	var ue usageError
	switch {
	case err == nil:
		return cli.ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "pql: %s\nRun \"pql help\" for usage.\n", ue.msg)
		return cli.ExitUsage
	default:
		fmt.Fprintf(stderr, "%v\n", err)
		return cli.ExitFail
	}
}

// hasRelease reports whether --release (or -release, --release=true) appears before "--".
func hasRelease(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--release", "-release", "--release=true", "-release=true":
			return true
		}
	}
	return false
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("release", false, "release mode")
	ks := fs.String("k", "", "keyset file")
	fs.StringVar(ks, "keyset", "", "keyset file")
	return fs, ks
}

// parse accepts flags before or after the single FILE argument; "--" ends the flags.
func parse(fs *flag.FlagSet, args []string) (string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return "", usagef("%s: %v", fs.Name(), err)
		}
		rest := fs.Args()
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			pos = append(pos, rest...)
			break
		}
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	if len(pos) != 1 || pos[0] == "" || pos[0] == "-" {
		return "", usagef("%s --release: exactly one FILE is required (not stdin)", fs.Name())
	}
	return pos[0], nil
}

func loadKeyset(path, cmd string) (*keyset.Keyset, error) {
	if path == "" {
		return nil, usagef("%s --release: -k KEYSET is required", cmd)
	}
	return keyset.LoadFile(path)
}

func signRelease(args []string, stdout io.Writer) error {
	fs, ksPath := newFlags("sign")
	out := fs.String("o", "", "signature file (default FILE.pqlsig)")
	fs.StringVar(out, "out", "", "signature file (default FILE.pqlsig)")
	force := fs.Bool("force", false, "overwrite an existing signature file")
	file, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *out == "" {
		*out = file + Ext
	}
	if *out == "-" {
		return usagef("sign --release: the signature is written to a file, not stdout")
	}
	ks, err := loadKeyset(*ksPath, "sign")
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	text, err := sign.SignText(ks, msg)
	if err != nil {
		return err
	}
	if err := writeSig(*out, []byte(text+"\n"), *force); err != nil {
		return err
	}
	fmt.Fprintln(stdout, *out)
	return nil
}

// writeSig writes the signature with mode 0644: refusing an existing file unless force, and then
// replacing it atomically (temp file + rename) so a reader never sees a half-written signature.
func writeSig(path string, b []byte, force bool) error {
	if !force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("pql: %s exists (use --force to replace it)", path)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pqlsig-*")
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	if !force {
		// Link fails if path appeared meanwhile, so a concurrent signer is never overwritten.
		if err := os.Link(name, path); err != nil {
			return fmt.Errorf("pql: %w", err)
		}
		return nil
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	return nil
}

func verifyRelease(args []string, stdout io.Writer) error {
	fs, ksPath := newFlags("verify")
	sigPath := fs.String("sig", "", "signature file (default FILE.pqlsig)")
	file, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *sigPath == "" {
		*sigPath = file + Ext
	}
	if *sigPath == "-" {
		return usagef("verify --release: --sig must be a file")
	}
	ks, err := loadKeyset(*ksPath, "verify")
	if err != nil {
		return err
	}
	sigBytes, err := readSig(*sigPath)
	if errors.Is(err, errSigTooLarge) {
		return pql.ErrVerify
	}
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	msg, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	if verifySig(ks, msg, sigBytes) != nil {
		return pql.ErrVerify
	}
	fmt.Fprintln(stdout, "ok")
	return nil
}

var errSigTooLarge = errors.New("signature file too large")

// readSig reads a signature file bounded: at most the longest "pqlg." text plus "\r\n", + 1 byte
// (spec/limits.md). A binary signature is shorter than that.
func readSig(path string) ([]byte, error) {
	const limit = pql.MaxSigText + 2
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errSigTooLarge
	}
	return b, nil
}

// verifySig accepts the text form (one optional trailing newline) or a binary PQLG signature.
func verifySig(ks *keyset.Keyset, msg, sigBytes []byte) error {
	s := string(sigBytes)
	if len(s) >= len(sign.TextPrefix) && s[:len(sign.TextPrefix)] == sign.TextPrefix {
		if n := len(s); n > 0 && s[n-1] == '\n' {
			s = s[:n-1]
			if n := len(s); n > 0 && s[n-1] == '\r' {
				s = s[:n-1]
			}
		}
		return sign.VerifyText(ks, msg, s)
	}
	return sign.Verify(ks, msg, sigBytes)
}
