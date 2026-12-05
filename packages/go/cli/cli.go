// Package cli implements the pql command line (keys, seal, open, sign, verify). The binary lives in
// the repository's cli/ module; this package holds the logic so `go test ./...` in packages/go
// covers it.
package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/audit"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitFail  = 1 // the operation failed: open/verify rejected, bad keyset, I/O error
	ExitUsage = 2
)

const usage = `pql: post-quantum seal, open, sign and verify (PQL v0, suite PQL-DEFAULT)

Usage:
  pql keys new --purpose seal|sign|token --out KEYSET [--public-out PUBLIC]
  pql keys add KEYSET                    add an active key, print its kid
  pql keys promote KEYSET KID            make KID the primary key
  pql keys public KEYSET [-o PUBLIC]     write the keyset without secrets
  pql seal   -k KEYSET [--text] [-o OUT] [IN]
  pql open   -k KEYSET [-o OUT] [IN]     accepts binary or "pql1." text
  pql sign   -k KEYSET [--text] [-o OUT] [IN]
  pql verify -k KEYSET --sig SIG [IN]    SIG is binary or "pqlg." text
  pql audit verify -k KEYSET [--length N] [--head HEX] [LOG]   find the first bad audit log entry

IN and OUT default to stdin and stdout ("-" also means stdin/stdout). Flags may come before or after
IN; "--" ends the flags.
Private keysets are secrets: they are written with mode 0600 and must never be committed.
Exit status: 0 ok, 1 failed (open or verify rejected, bad keyset, I/O), 2 usage error.
`

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// errUsage marks a usage error (exit 2).
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

func usageErr(format string, a ...any) error { return errUsage{fmt.Sprintf(format, a...)} }

// Main runs the pql command with args (without the program name) and returns the exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := &env{stdin: stdin, stdout: stdout, stderr: stderr}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return ExitUsage
		}
		return ExitOK
	}
	var err error
	switch args[0] {
	case "keys":
		err = e.keys(args[1:])
	case "seal":
		err = e.seal(args[1:])
	case "open":
		err = e.open(args[1:])
	case "sign":
		err = e.sign(args[1:])
	case "verify":
		err = e.verify(args[1:])
	case "audit":
		return audit.RunCLI(args[1:], stdin, stdout, stderr)
	default:
		err = usageErr("unknown command %q", args[0])
	}
	var ue errUsage
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "pql: %s\nRun \"pql help\" for usage.\n", ue.msg)
		return ExitUsage
	default:
		fmt.Fprintf(stderr, "%v\n", err)
		return ExitFail
	}
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parse parses flags before or after the positional arguments (the flag package stops at the
// first positional). "--" still ends flag parsing: everything after it is positional.
func parse(fs *flag.FlagSet, args []string, minPos, maxPos int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageErr("%s: %v", fs.Name(), err)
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
	if len(pos) < minPos || len(pos) > maxPos {
		return nil, usageErr("%s: wrong number of arguments", fs.Name())
	}
	return pos, nil
}

// ---------- keys ----------

func (e *env) keys(args []string) error {
	if len(args) == 0 {
		return usageErr("keys: want new, add, promote or public")
	}
	switch args[0] {
	case "new":
		fs := newFlags("keys new")
		purpose := fs.String("purpose", "", "seal, sign or token")
		out := fs.String("out", "", "private keyset file to create")
		pubOut := fs.String("public-out", "", "public keyset file to create")
		if _, err := parse(fs, args[1:], 0, 0); err != nil {
			return err
		}
		if *out == "" || *out == "-" {
			return usageErr("keys new: --out FILE is required (a private keyset is never printed)")
		}
		p, err := keyset.ParsePurpose(*purpose)
		if err != nil {
			return usageErr("keys new: --purpose must be seal, sign or token")
		}
		ks, err := keyset.Create(p)
		if err != nil {
			return err
		}
		if err := writeKeyset(*out, ks, true); err != nil {
			return err
		}
		if *pubOut != "" {
			if err := writeKeyset(*pubOut, keyset.Public(ks), true); err != nil {
				return err
			}
		}
		fmt.Fprintln(e.stdout, ks.Primary().KidHex())
		return nil
	case "add":
		pos, err := parse(newFlags("keys add"), args[1:], 1, 1)
		if err != nil {
			return err
		}
		unlock, err := lockKeyset(pos[0])
		if err != nil {
			return err
		}
		defer unlock()
		ks, err := keyset.LoadFile(pos[0])
		if err != nil {
			return err
		}
		kid, err := keyset.Add(ks)
		if err != nil {
			return err
		}
		if err := writeKeyset(pos[0], ks, false); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, kid)
		return nil
	case "promote":
		pos, err := parse(newFlags("keys promote"), args[1:], 2, 2)
		if err != nil {
			return err
		}
		unlock, err := lockKeyset(pos[0])
		if err != nil {
			return err
		}
		defer unlock()
		ks, err := keyset.LoadFile(pos[0])
		if err != nil {
			return err
		}
		if !ks.IsPrivate() {
			return fmt.Errorf("%w: promote needs the private keyset", pql.ErrKeyset)
		}
		if err := keyset.Promote(ks, pos[1]); err != nil {
			return err
		}
		return writeKeyset(pos[0], ks, false)
	case "public":
		fs := newFlags("keys public")
		out := fs.String("o", "-", "output file")
		pos, err := parse(fs, args[1:], 1, 1)
		if err != nil {
			return err
		}
		ks, err := keyset.LoadFile(pos[0])
		if err != nil {
			return err
		}
		b, err := keyset.Marshal(keyset.Public(ks))
		if err != nil {
			return err
		}
		return e.write(*out, b, 0o644)
	}
	return usageErr("keys: unknown subcommand %q", args[0])
}

// lockWait is how long keys add/promote wait for another pql process to release a keyset.
const lockWait = 3 * time.Second

// lockKeyset takes an exclusive lock on path for a read-modify-write (keys add, keys promote) by
// creating path+".lock" with O_EXCL, so concurrent updates cannot silently drop each other's keys.
// It waits up to lockWait, then fails closed and names the lock file (left by a crashed process,
// it must be removed by hand).
func lockKeyset(path string) (func(), error) {
	lock := path + ".lock"
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(lock) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("pql: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("pql: keyset is locked: %s exists (remove it if no other pql is running)", lock)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// writeKeyset writes a keyset file with mode 0600. create=true refuses to overwrite an existing
// file; create=false replaces the file atomically (temp file + rename in the same directory).
func writeKeyset(path string, ks *keyset.Keyset, create bool) error {
	b, err := keyset.Marshal(ks)
	if err != nil {
		return err
	}
	if create {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("pql: %w", err)
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			os.Remove(path)
			return fmt.Errorf("pql: %w", err)
		}
		if err := f.Close(); err != nil {
			os.Remove(path)
			return fmt.Errorf("pql: %w", err)
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pql-keyset-*")
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	return nil
}

// ---------- seal / open / sign / verify ----------

// Read limits of the CLI inputs (spec/limits.md). A text form may end in "\r\n" (textForm).
const (
	noLimit      = -1 // sign and verify messages have no PQL limit
	maxOpenInput = pql.MaxSealText + 2
	maxVerifySig = pql.MaxSigText + 2
)

// read reads FILE, or stdin for "" and "-". With limit >= 0 it reads at most limit + 1 bytes and
// fails with an error wrapping core.ErrTooLarge if there were more.
func (e *env) read(path string, limit int64) ([]byte, error) {
	var r io.Reader = e.stdin
	if path != "" && path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("pql: %w", err)
		}
		defer f.Close()
		r = f
	}
	var b []byte
	var err error
	if limit < 0 {
		b, err = io.ReadAll(r)
	} else {
		b, err = core.ReadLimit(r, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("pql: reading %s: %w", inName(path), err)
	}
	return b, nil
}

func inName(path string) string {
	if path == "" || path == "-" {
		return "stdin"
	}
	return path
}

func (e *env) write(path string, b []byte, perm os.FileMode) error {
	if path == "" || path == "-" {
		_, err := e.stdout.Write(b)
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return fmt.Errorf("pql: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("pql: %w", err)
	}
	return nil
}

func ioFlags(name string, text bool) (*flag.FlagSet, *string, *string, *bool) {
	fs := newFlags(name)
	ks := fs.String("k", "", "keyset file")
	fs.StringVar(ks, "keyset", "", "keyset file")
	out := fs.String("o", "-", "output file")
	fs.StringVar(out, "out", "-", "output file")
	var t *bool
	if text {
		t = fs.Bool("text", false, "write the text form")
	}
	return fs, ks, out, t
}

func loadKS(path, cmd string) (*keyset.Keyset, error) {
	if path == "" {
		return nil, usageErr("%s: -k KEYSET is required", cmd)
	}
	return keyset.LoadFile(path)
}

func inArg(pos []string) string {
	if len(pos) == 1 {
		return pos[0]
	}
	return "-"
}

// textForm returns b without one trailing newline if it starts with prefix (a text form read
// from a file), else nil.
func textForm(b []byte, prefix string) (string, bool) {
	if !bytes.HasPrefix(b, []byte(prefix)) {
		return "", false
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	return string(b), true
}

func (e *env) seal(args []string) error {
	fs, ksPath, out, text := ioFlags("seal", true)
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	ks, err := loadKS(*ksPath, "seal")
	if err != nil {
		return err
	}
	pt, err := e.read(inArg(pos), pql.MaxPlaintext)
	if err != nil {
		return err
	}
	env, err := seal.Seal(ks, pt)
	if err != nil {
		return err
	}
	if *text {
		env = []byte(seal.Encode(env) + "\n")
	}
	return e.write(*out, env, 0o644)
}

func (e *env) open(args []string) error {
	fs, ksPath, out, _ := ioFlags("open", false)
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	ks, err := loadKS(*ksPath, "open")
	if err != nil {
		return err
	}
	in, err := e.read(inArg(pos), maxOpenInput)
	if errors.Is(err, core.ErrTooLarge) {
		return pql.ErrOpen
	}
	if err != nil {
		return err
	}
	var pt []byte
	if s, ok := textForm(in, seal.TextPrefix); ok {
		pt, err = seal.OpenText(ks, s)
	} else {
		pt, err = seal.Open(ks, in)
	}
	if err != nil {
		return pql.ErrOpen // nothing is written on failure
	}
	return e.write(*out, pt, 0o600)
}

func (e *env) sign(args []string) error {
	fs, ksPath, out, text := ioFlags("sign", true)
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	ks, err := loadKS(*ksPath, "sign")
	if err != nil {
		return err
	}
	msg, err := e.read(inArg(pos), noLimit)
	if err != nil {
		return err
	}
	sig, err := sign.Sign(ks, msg)
	if err != nil {
		return err
	}
	if *text {
		sig = []byte(sign.Encode(sig) + "\n")
	}
	return e.write(*out, sig, 0o644)
}

func (e *env) verify(args []string) error {
	fs := newFlags("verify")
	ksPath := fs.String("k", "", "keyset file")
	fs.StringVar(ksPath, "keyset", "", "keyset file")
	sigPath := fs.String("sig", "", "signature file")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	if *sigPath == "" || *sigPath == "-" {
		return usageErr("verify: --sig FILE is required")
	}
	ks, err := loadKS(*ksPath, "verify")
	if err != nil {
		return err
	}
	sigBytes, err := e.read(*sigPath, maxVerifySig)
	if errors.Is(err, core.ErrTooLarge) {
		return pql.ErrVerify
	}
	if err != nil {
		return err
	}
	msg, err := e.read(inArg(pos), noLimit)
	if err != nil {
		return err
	}
	if s, ok := textForm(sigBytes, sign.TextPrefix); ok {
		err = sign.VerifyText(ks, msg, s)
	} else {
		err = sign.Verify(ks, msg, sigBytes)
	}
	if err != nil {
		return pql.ErrVerify
	}
	fmt.Fprintln(e.stdout, "ok")
	return nil
}
