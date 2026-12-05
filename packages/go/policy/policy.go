// Package policy loads pql.policy.yaml, the one file that picks a suite and the app-wide crypto
// switches. v0 reads a strict, flat subset of YAML (no third-party parser):
//
//	suite: PQL-DEFAULT       # PQL-DEFAULT | PQL-HIGH | PQL-CNSA (spec/suites.md)
//	fips: false              # true = FIPS mode (package fips); fails unless crypto/fips140 is on
//	legacy: deny             # deny (default) | verify-only: may legacy.VerifyJwt read old tokens?
//	rotate_every: 90d        # optional rotation reminder: <n>d, <n>h, <n>m or <n>s
//	cbom: ./cbom.json        # optional CBOM output path
//
// One "key: value" per line, "#" comments, optional single or double quotes around a value.
// Unknown keys, duplicate keys, indentation, lists and empty values are errors.
package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/fips"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

// FileName is the conventional policy file name.
const FileName = "pql.policy.yaml"

// Legacy modes.
const (
	LegacyVerifyOnly = "verify-only"
	LegacyDeny       = "deny"
)

// Policy is a loaded policy. Load is what enforces fips: it calls fips.Enable for "fips: true",
// while a Policy built by hand with FIPS: true turns nothing on.
type Policy struct {
	Suite       string        // "PQL-DEFAULT", "PQL-HIGH" or "PQL-CNSA"
	FIPS        bool          // FIPS mode: Load turned it on (fips.Enable) for the whole process
	Legacy      string        // LegacyVerifyOnly or LegacyDeny
	RotateEvery time.Duration // 0 = not set
	CBOM        string        // "" = not set
}

// Default returns the policy used when no file is given: PQL-DEFAULT, no FIPS switch, legacy
// keys denied.
func Default() *Policy {
	return &Policy{Suite: "PQL-DEFAULT", Legacy: LegacyDeny}
}

func errf(line int, format string, a ...any) error {
	if line > 0 {
		return fmt.Errorf("%w: line %d: "+format, append([]any{pql.ErrPolicy, line}, a...)...)
	}
	return fmt.Errorf("%w: "+format, append([]any{pql.ErrPolicy}, a...)...)
}

// Load parses policy file bytes. Missing keys keep their Default values. A policy with
// "fips: true" turns FIPS mode on for the whole process (fips.Enable, which cannot be undone) and
// fails, with an error wrapping pql.ErrPolicy, when the Go Cryptographic Module is not in FIPS
// 140-3 mode. Enable runs only after the whole file parsed.
func Load(data []byte) (*Policy, error) {
	if len(data) > pql.MaxPolicyBytes {
		return nil, errf(0, "policy larger than %d bytes", pql.MaxPolicyBytes)
	}
	p := Default()
	seen := map[string]bool{}
	for i, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		n := i + 1
		line := strings.TrimRight(raw, " \t")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if line != strings.TrimLeft(line, " \t") {
			return nil, errf(n, "indentation is not supported")
		}
		key, rest, ok := strings.Cut(line, ":")
		if !ok || key == "" || strings.ContainsAny(key, " \t\"'") {
			return nil, errf(n, "want \"key: value\"")
		}
		val, err := scalar(rest)
		if err != nil {
			return nil, errf(n, "%s: %v", key, err)
		}
		if seen[key] {
			return nil, errf(n, "duplicate key %q", key)
		}
		seen[key] = true
		switch key {
		case "suite":
			if val != "PQL-DEFAULT" && val != "PQL-HIGH" && val != "PQL-CNSA" {
				return nil, errf(n, "suite %q is not supported (want PQL-DEFAULT, PQL-HIGH or PQL-CNSA)", val)
			}
			p.Suite = val
		case "fips":
			b, err := strconv.ParseBool(val)
			if err != nil || (val != "true" && val != "false") {
				return nil, errf(n, "fips must be true or false")
			}
			p.FIPS = b
		case "legacy":
			if val != LegacyVerifyOnly && val != LegacyDeny {
				return nil, errf(n, "legacy must be %q or %q", LegacyVerifyOnly, LegacyDeny)
			}
			p.Legacy = val
		case "rotate_every":
			d, err := duration(val)
			if err != nil {
				return nil, errf(n, "rotate_every: %v", err)
			}
			p.RotateEvery = d
		case "cbom":
			p.CBOM = val
		default:
			return nil, errf(n, "unknown key %q", key)
		}
	}
	if p.FIPS {
		if err := fips.Enable(); err != nil {
			return nil, errf(0, "fips: true but FIPS mode cannot be turned on: %v", err)
		}
	}
	return p, nil
}

// LoadFile reads and parses a policy file. It reads at most pql.MaxPolicyBytes + 1 bytes.
func LoadFile(path string) (*Policy, error) {
	b, err := core.ReadFileLimit(path, pql.MaxPolicyBytes)
	if err != nil {
		return nil, errf(0, "%v", err)
	}
	return Load(b)
}

// scalar parses the value part of a line: optional quotes, then an optional "# comment".
func scalar(s string) (string, error) {
	s = strings.TrimLeft(s, " \t")
	if s == "" || strings.HasPrefix(s, "#") {
		return "", fmt.Errorf("empty value")
	}
	if q := s[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", fmt.Errorf("unterminated quote")
		}
		val, rest := s[1:1+end], strings.TrimLeft(s[2+end:], " \t")
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", fmt.Errorf("text after quoted value")
		}
		if q == '"' && strings.ContainsRune(val, '\\') {
			return "", fmt.Errorf("escapes are not supported")
		}
		return val, nil
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	} else if i := strings.Index(s, "\t#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, " \t")
	// Flow collections, anchors, aliases, tags, block scalars and list items are not plain scalars.
	if strings.ContainsAny(s[:1], "[]{}&*!|>%@`") || s == "-" || strings.HasPrefix(s, "- ") {
		return "", fmt.Errorf("only plain scalars are supported")
	}
	return s, nil
}

func duration(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("want <n>d, <n>h, <n>m or <n>s")
	}
	n, err := strconv.ParseUint(s[:len(s)-1], 10, 32)
	if err != nil || n == 0 || s[0] == '+' {
		return 0, fmt.Errorf("want a positive whole number before the unit")
	}
	unit := map[byte]time.Duration{'d': 24 * time.Hour, 'h': time.Hour, 'm': time.Minute, 's': time.Second}[s[len(s)-1]]
	if unit == 0 {
		return 0, fmt.Errorf("unit must be d, h, m or s")
	}
	if n > uint64((1<<62)/unit) {
		return 0, fmt.Errorf("too long")
	}
	return time.Duration(n) * unit, nil
}
