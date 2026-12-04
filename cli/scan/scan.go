// Package scan implements `pql scan`: it walks source trees and configuration and reports every
// cryptographic algorithm it can see, classified by algorithm, use and whether a quantum computer
// breaks it.
//
// What it reads:
//   - Node (.js .mjs .cjs .ts .tsx ...), Python (.py) and Go (.go) source: node:crypto, Web Crypto,
//     pyca cryptography, PyCryptodome, Go crypto/* calls and JWS/JWE algorithm names;
//   - package manifests (package.json, requirements*.txt, pyproject.toml, Pipfile, go.mod):
//     dependencies that bring classical public-key crypto (JWT, RSA, ECC, SSH libraries);
//   - JWT/JWKS: JWK sets and single JWKs in JSON, compact JWTs anywhere (only the header is read);
//   - TLS configuration (nginx, Apache, HAProxy, OpenSSL, YAML): cipher suites, groups, protocols;
//   - SSH configuration (sshd_config, ssh_config) and OpenSSH public/private key files;
//   - PEM and DER certificates and keys.
//
// The scanner never prints secrets: evidence is redacted, tokens and keys are summarized.
package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is one cryptographic algorithm use the scanner found.
type Finding struct {
	File              string    `json:"file"`           // slash-separated, relative to the scan root
	Line              int       `json:"line,omitempty"` // 1-based; 0 when not line-addressable
	Kind              string    `json:"kind"`           // source, manifest, jwt, jwks, tls-config, ssh-config, ssh-key, certificate, key
	Language          string    `json:"language,omitempty"`
	Algorithm         string    `json:"algorithm"`
	Param             string    `json:"param,omitempty"` // key size or parameter set, e.g. "2048"
	Use               string    `json:"use"`             // see the Use* constants
	QuantumVulnerable bool      `json:"quantumVulnerable"`
	Rule              string    `json:"rule"`
	Evidence          string    `json:"evidence,omitempty"`
	Detail            string    `json:"detail,omitempty"`
	Library           *Library  `json:"library,omitempty"`
	Cert              *CertInfo `json:"certificate,omitempty"`
	Suite             string    `json:"suite,omitempty"` // TLS cipher suite or SSH algorithm name as written
}

// Uses.
const (
	UseKeyGen     = "key-generation"
	UseSignature  = "signature"
	UseKeyExch    = "key-exchange"
	UseEncryption = "encryption"
	UseSymmetric  = "symmetric-encryption"
	UseHash       = "hashing"
	UseMAC        = "mac"
	UseCert       = "certificate"
	UsePublicKey  = "public-key"
	UsePrivateKey = "private-key"
	UseProtocol   = "protocol"
	UseDependency = "dependency"
)

// Library describes a dependency finding.
type Library struct {
	Ecosystem string `json:"ecosystem"` // npm, pypi, golang
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"` // as written in the manifest
}

// CertInfo describes an X.509 certificate finding.
type CertInfo struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	Serial       string `json:"serial"`
	NotBefore    string `json:"notBefore"` // RFC 3339, UTC
	NotAfter     string `json:"notAfter"`
	SigAlgorithm string `json:"signatureAlgorithm"` // canonical name
	SHA256       string `json:"sha256"`             // fingerprint of the DER
	Format       string `json:"format"`             // PEM or DER
}

// Report is the JSON output of `pql scan --format json`.
type Report struct {
	Format   string    `json:"format"` // "pql-scan/v1"
	Roots    []string  `json:"roots"`
	Files    int       `json:"files"`
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
}

// Summary counts findings.
type Summary struct {
	Findings          int `json:"findings"`
	QuantumVulnerable int `json:"quantumVulnerable"`
}

// ReportFormat identifies the JSON report layout.
const ReportFormat = "pql-scan/v1"

// Options control a scan.
type Options struct {
	Exclude []string // extra directory or file base names to skip
	MaxSize int64    // bytes; larger files are skipped (default 4 MiB)
}

// DefaultExclude lists directories that are never walked.
var DefaultExclude = []string{".git", ".hg", ".svn", "node_modules", "vendor", ".toolchain", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}

const defaultMaxSize = 4 << 20

// Scan walks each root (a directory or a file) and returns the report. With one root, file paths
// are relative to it; with several, they are prefixed with the root as given.
func Scan(roots []string, opt Options) (*Report, error) {
	if opt.MaxSize <= 0 {
		opt.MaxSize = defaultMaxSize
	}
	skip := map[string]bool{}
	for _, n := range DefaultExclude {
		skip[n] = true
	}
	for _, n := range opt.Exclude {
		skip[n] = true
	}
	rep := &Report{Format: ReportFormat, Roots: roots, Findings: []Finding{}}
	for _, root := range roots {
		st, err := os.Lstat(root)
		if err != nil {
			return nil, fmt.Errorf("pql scan: %w", err)
		}
		prefix := func(rel string) string {
			if len(roots) == 1 {
				return rel
			}
			return filepath.ToSlash(filepath.Join(root, rel))
		}
		if !st.IsDir() {
			if !st.Mode().IsRegular() {
				return nil, fmt.Errorf("pql scan: %s: not a regular file or directory", root)
			}
			rel := filepath.Base(root)
			if len(roots) > 1 {
				rel = filepath.ToSlash(root)
			}
			if fs, ok := scanFile(root, rel, st.Size(), opt.MaxSize); ok {
				rep.Files++
				rep.Findings = append(rep.Findings, fs...)
			}
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if path == root {
					return err
				}
				return nil // unreadable entries are skipped
			}
			if path != root && skip[d.Name()] {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() { // directories are walked; symlinks and devices are never followed
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return nil
			}
			if found, ok := scanFile(path, prefix(filepath.ToSlash(rel)), info.Size(), opt.MaxSize); ok {
				rep.Files++
				rep.Findings = append(rep.Findings, found...)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("pql scan: %w", err)
		}
	}
	rep.Findings = dedupe(rep.Findings)
	rep.Summary.Findings = len(rep.Findings)
	for _, f := range rep.Findings {
		if f.QuantumVulnerable {
			rep.Summary.QuantumVulnerable++
		}
	}
	return rep, nil
}

func dedupe(in []Finding) []Finding {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return a.Use < b.Use
	})
	out := in[:0]
	seen := map[string]bool{}
	for _, f := range in {
		k := fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%s", f.File, f.Line, f.Algorithm, f.Param, f.Use)
		if f.Library != nil {
			k += "\x00" + f.Library.Name
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// textFile holds a file read for scanning.
type textFile struct {
	rel   string
	base  string
	ext   string
	data  []byte
	lines []string
}

// scanFile reads one file and runs every detector that applies. ok is false when the file was
// skipped (too large, unreadable or binary).
func scanFile(path, rel string, size, max int64) ([]Finding, bool) {
	if size > max {
		return nil, false
	}
	data, err := readLimited(path, max)
	if err != nil {
		return nil, false
	}
	base := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(base))
	if isBinary(data) {
		if ext == ".der" || ext == ".cer" || ext == ".crt" {
			return scanDER(rel, data), true
		}
		return nil, false
	}
	tf := &textFile{rel: rel, base: base, ext: ext, data: data}
	tf.lines = strings.Split(string(data), "\n")
	for i, l := range tf.lines {
		tf.lines[i] = strings.TrimSuffix(l, "\r")
	}
	var out []Finding
	lang := sourceLanguage(ext)
	switch {
	case lang != "":
		out = append(out, scanSource(tf, lang)...)
	case isManifest(base):
		out = append(out, scanManifest(tf)...)
	}
	jwks := false
	if ext == ".json" || ext == ".jwks" || ext == ".jwk" {
		var js []Finding
		js, jwks = scanJWKS(tf)
		out = append(out, js...)
	}
	// An OpenSSH config gets only the SSH detector: its Ciphers/KexAlgorithms lines use
	// OpenSSH names, which the TLS and JWT-config detectors would misclassify.
	sshConf := isSSHConfig(path, base)
	if !jwks && !sshConf && lang == "" && isConfig(base, ext) {
		out = append(out, scanAlgConfig(tf)...)
	}
	if !sshConf && lang == "" && isTLSConfigCandidate(base, ext) {
		out = append(out, scanTLSConfig(tf)...)
	}
	if sshConf {
		out = append(out, scanSSHConfig(tf)...)
	}
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		out = append(out, scanPEM(tf)...)
	}
	if bytes.Contains(data, []byte("eyJ")) {
		out = append(out, scanJWTs(tf)...)
	}
	if sshKeyHint.Match(data) {
		out = append(out, scanSSHPublicKeys(tf)...)
	}
	return out, true
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

func sourceLanguage(ext string) string {
	switch ext {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
		return "node"
	case ".py":
		return "python"
	case ".go":
		return "go"
	}
	return ""
}

func isConfig(base, ext string) bool {
	switch ext {
	case ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cnf", ".cfg", ".properties", ".env", ".xml", ".jwk", ".jwks":
		return true
	}
	return base == ".env" || strings.HasPrefix(base, ".env.")
}

// lineOf returns the 1-based line number of byte offset off in data.
func lineOf(data []byte, off int) int {
	if off > len(data) {
		off = len(data)
	}
	return bytes.Count(data[:off], []byte("\n")) + 1
}

var (
	longToken = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
	jwtLike   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.?[A-Za-z0-9_-]*`)
	spaces    = regexp.MustCompile(`\s+`)
)

// redact shortens a line for the report and removes anything that could be key material or a
// token: JWT-shaped strings and long base64/hex runs.
func redact(s string) string {
	s = jwtLike.ReplaceAllString(s, "[jwt]")
	s = longToken.ReplaceAllString(s, "[redacted]")
	s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
	if r := []rune(s); len(r) > 160 {
		s = string(r[:157]) + "..."
	}
	return s
}

// ---------- command line ----------

const usage = `Usage: pql scan [--format text|json] [-o OUT] [--exclude NAME]... [--fail-on-vulnerable] [PATH...]

Scans PATH (default ".") for cryptography: Node/Python/Go source, package manifests, JWT/JWKS,
TLS and SSH configuration, PEM/DER certificates and keys. Every finding is classified by
algorithm, use and whether it is quantum-vulnerable (broken by Shor's algorithm).

  --format text|json     text table (default) or the pql-scan/v1 JSON report (input to pql cbom)
  -o OUT                 write to OUT instead of stdout
  --exclude NAME         skip files and directories with this base name (repeatable); always
                         skipped: ` + ".git node_modules vendor .toolchain __pycache__ .venv venv" + `
  --fail-on-vulnerable   exit 3 when any finding is quantum-vulnerable

Symlinks are not followed. Files over 4 MiB are skipped. Evidence is redacted: keys and tokens
are never printed.
Exit status: 0 ok, 1 error, 2 usage error, 3 quantum-vulnerable findings (with --fail-on-vulnerable).
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// ParseArgs parses flags before or after positional arguments; "--" ends flags.
func ParseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// WriteOut writes b to path, or to stdout when path is "" or "-".
func WriteOut(path string, b []byte, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := stdout.Write(b)
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Main runs `pql scan` (args exclude the command name) and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "text", "")
	out := fs.String("o", "-", "")
	fs.StringVar(out, "out", "-", "")
	var exclude multi
	fs.Var(&exclude, "exclude", "")
	failVuln := fs.Bool("fail-on-vulnerable", false, "")
	help := fs.Bool("h", false, "")
	fs.BoolVar(help, "help", false, "")
	pos, err := ParseArgs(fs, args)
	if err != nil || *help {
		if *help {
			fmt.Fprint(stderr, usage)
			return 0
		}
		fmt.Fprintf(stderr, "pql scan: %v\n%s", err, usage)
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "pql scan: --format must be text or json\n")
		return 2
	}
	if len(pos) == 0 {
		pos = []string{"."}
	}
	rep, err := Scan(pos, Options{Exclude: exclude})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var b []byte
	if *format == "json" {
		b, err = json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "pql scan:", err)
			return 1
		}
		b = append(b, '\n')
	} else {
		b = Text(rep)
	}
	if err := WriteOut(*out, b, stdout); err != nil {
		fmt.Fprintln(stderr, "pql scan:", err)
		return 1
	}
	if *failVuln && rep.Summary.QuantumVulnerable > 0 {
		return 3
	}
	return 0
}

// Text renders the report as a table.
func Text(rep *Report) []byte {
	var b bytes.Buffer
	for _, f := range rep.Findings {
		qv := "no "
		if f.QuantumVulnerable {
			qv = "YES"
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		alg := f.Algorithm
		if f.Param != "" {
			alg += " (" + f.Param + ")"
		}
		fmt.Fprintf(&b, "%-3s  %-24s  %-20s  %s", qv, alg, f.Use, loc)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "  %s", f.Evidence)
		} else if f.Detail != "" {
			fmt.Fprintf(&b, "  %s", f.Detail)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%d files, %d findings, %d quantum-vulnerable\n", rep.Files, rep.Summary.Findings, rep.Summary.QuantumVulnerable)
	return b.Bytes()
}
