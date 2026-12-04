// Package cbom implements `pql cbom`: it turns a pql scan report into a CycloneDX 1.7
// Cryptography Bill of Materials (CBOM) that validates against the official schema
// (cli/cbom/schema/bom-1.7.schema.json, checked by cli/cbom/validate.py).
//
// Mapping:
//   - every algorithm seen becomes a cryptographic-asset component (assetType "algorithm") with
//     its occurrences as evidence;
//   - X.509 certificates become assetType "certificate", linked to their key and signature
//     algorithms;
//   - keys (PEM, JWK, OpenSSH) become assetType "related-crypto-material" (type, size, format;
//     never the key itself);
//   - TLS and SSH configuration files become assetType "protocol" with their cipher suites;
//   - crypto dependencies from manifests become "library" components the application depends on.
//
// Every component carries the property pql:quantumVulnerable ("true" or "false").
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Motiontic/pqs/cli/scan"
)

// SpecVersion is the CycloneDX version written.
const SpecVersion = "1.7"

// Version of the pql tool recorded in metadata.tools.
const ToolVersion = "0.1.0"

// BOM is the subset of the CycloneDX 1.7 document pql writes.
type BOM struct {
	Schema       string       `json:"$schema"`
	BomFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Lifecycles []Phase    `json:"lifecycles"`
	Tools      Tools      `json:"tools"`
	Component  Component  `json:"component"`
	Properties []Property `json:"properties,omitempty"`
}

type Phase struct {
	Phase string `json:"phase"`
}

type Tools struct {
	Components []Component `json:"components"`
}

type Component struct {
	Type             string            `json:"type"`
	BomRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	Purl             string            `json:"purl,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type CryptoProperties struct {
	AssetType                       string                 `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedMaterial       `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties    `json:"protocolProperties,omitempty"`
	OID                             string                 `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	AlgorithmFamily          string   `json:"algorithmFamily,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string   `json:"ellipticCurve,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment"`
	ImplementationPlatform   string   `json:"implementationPlatform"`
	Mode                     string   `json:"mode,omitempty"`
	Padding                  string   `json:"padding,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type Related struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type CertificateProperties struct {
	SerialNumber               string    `json:"serialNumber,omitempty"`
	SubjectName                string    `json:"subjectName,omitempty"`
	IssuerName                 string    `json:"issuerName,omitempty"`
	NotValidBefore             string    `json:"notValidBefore,omitempty"`
	NotValidAfter              string    `json:"notValidAfter,omitempty"`
	CertificateFormat          string    `json:"certificateFormat,omitempty"`
	CertificateFileExtension   string    `json:"certificateFileExtension,omitempty"`
	Fingerprint                *Hash     `json:"fingerprint,omitempty"`
	RelatedCryptographicAssets []Related `json:"relatedCryptographicAssets,omitempty"`
}

type RelatedMaterial struct {
	Type                       string    `json:"type"`
	Size                       int       `json:"size,omitempty"`
	Format                     string    `json:"format,omitempty"`
	RelatedCryptographicAssets []Related `json:"relatedCryptographicAssets,omitempty"`
}

type CipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type ProtocolProperties struct {
	Type                       string        `json:"type"`
	Version                    string        `json:"version,omitempty"`
	CipherSuites               []CipherSuite `json:"cipherSuites,omitempty"`
	RelatedCryptographicAssets []Related     `json:"relatedCryptographicAssets,omitempty"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// Options control Build.
type Options struct {
	Name      string    // metadata.component name (default: the scan root's base name)
	Timestamp time.Time // default: now
	Serial    string    // urn:uuid:...; default: a random v4 UUID
}

func intp(v int) *int { return &v }

func boolProp(name string, v bool) Property {
	return Property{Name: name, Value: strconv.FormatBool(v)}
}

var slugRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func slug(s string) string { return strings.Trim(slugRe.ReplaceAllString(s, "-"), "-") }

// assetName is the component name for an algorithm with its parameter ("RSA" + "2048" ->
// "RSA-2048").
func assetName(alg, param string) string {
	if param == "" {
		return alg
	}
	if _, err := strconv.Atoi(param); err == nil && !strings.HasSuffix(alg, param) {
		return alg + "-" + param
	}
	return alg
}

// rsaClassical is the classical security level of an RSA/DSA/DH modulus (NIST SP 800-57 Part 1).
func rsaClassical(bits int) int {
	switch {
	case bits < 2048:
		return 80
	case bits < 3072:
		return 112
	case bits < 7680:
		return 128
	case bits < 15360:
		return 192
	}
	return 256
}

func primitiveForUse(use string) string {
	switch use {
	case scan.UseSignature:
		return "signature"
	case scan.UseKeyExch:
		return "key-agree"
	case scan.UseEncryption:
		return "pke"
	case scan.UseHash:
		return "hash"
	case scan.UseMAC:
		return "mac"
	case scan.UseSymmetric:
		return "block-cipher"
	}
	return "unknown"
}

type builder struct {
	bom       *BOM
	algIdx    map[string]int // bom-ref -> index in components
	refs      map[string]bool
	vulnByRef map[string]bool
}

func (b *builder) unique(ref string) string {
	r := ref
	for i := 2; b.refs[r]; i++ {
		r = fmt.Sprintf("%s-%d", ref, i)
	}
	b.refs[r] = true
	return r
}

// algorithm returns the bom-ref of the algorithm component for alg/param, creating it.
func (b *builder) algorithm(alg, param, use string) string {
	name := assetName(alg, param)
	ref := "crypto/algorithm/" + slug(name)
	if _, ok := b.algIdx[ref]; ok {
		return ref
	}
	info, known := scan.Lookup(alg)
	ap := &AlgorithmProperties{
		Primitive: info.Primitive, AlgorithmFamily: info.Family, EllipticCurve: info.Curve,
		Mode: info.Mode, Padding: info.Padding, CryptoFunctions: info.Functions,
		ParameterSetIdentifier: info.Param,
		ExecutionEnvironment:   "software-plain-ram", ImplementationPlatform: "generic",
	}
	if !known || ap.Primitive == "" {
		ap.Primitive = primitiveForUse(use)
	}
	if param != "" {
		ap.ParameterSetIdentifier = param
	}
	classical := info.Classical
	if bits, err := strconv.Atoi(param); err == nil && (alg == "RSA" || strings.HasPrefix(alg, "RSA") || alg == "DSA" || alg == "DH") {
		classical = rsaClassical(bits)
	}
	if classical > 0 {
		ap.ClassicalSecurityLevel = intp(classical)
	}
	if info.Vulnerable {
		ap.NISTQuantumSecurityLevel = intp(0)
	} else if info.NISTQ > 0 {
		ap.NISTQuantumSecurityLevel = intp(info.NISTQ)
	}
	b.refs[ref] = true
	b.vulnByRef[ref] = info.Vulnerable
	b.algIdx[ref] = len(b.bom.Components)
	b.bom.Components = append(b.bom.Components, Component{
		Type: "cryptographic-asset", BomRef: ref, Name: name,
		CryptoProperties: &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap, OID: info.OID},
		Properties:       []Property{boolProp("pql:quantumVulnerable", info.Vulnerable)},
	})
	return ref
}

func (b *builder) occur(ref string, f scan.Finding) {
	c := &b.bom.Components[b.algIdx[ref]]
	if c.Evidence == nil {
		c.Evidence = &Evidence{}
	}
	ctx := f.Use
	if f.Detail != "" {
		ctx += "; " + f.Detail
	} else if f.Evidence != "" {
		ctx += "; " + f.Evidence
	}
	c.Evidence.Occurrences = append(c.Evidence.Occurrences, Occurrence{Location: f.File, Line: f.Line, AdditionalContext: ctx})
}

var exactVersion = regexp.MustCompile(`^v?[0-9]+(\.[0-9A-Za-z+-]+)*$`)

func purl(l *scan.Library) string {
	if !exactVersion.MatchString(l.Version) {
		return ""
	}
	switch l.Ecosystem {
	case "npm":
		name := l.Name
		if strings.HasPrefix(name, "@") {
			name = "%40" + strings.TrimPrefix(name, "@")
		}
		return "pkg:npm/" + name + "@" + url.PathEscape(l.Version)
	case "pypi":
		return "pkg:pypi/" + l.Name + "@" + url.PathEscape(l.Version)
	case "golang":
		return "pkg:golang/" + l.Name + "@" + url.PathEscape(l.Version)
	}
	return ""
}

func newSerial() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}

// Build converts a scan report into a CycloneDX 1.7 CBOM.
var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func Build(rep *scan.Report, opt Options) (*BOM, error) {
	if rep == nil || rep.Format != scan.ReportFormat {
		return nil, errors.New("pql cbom: not a " + scan.ReportFormat + " report")
	}
	if opt.Timestamp.IsZero() {
		opt.Timestamp = time.Now()
	}
	if opt.Serial == "" {
		s, err := newSerial()
		if err != nil {
			return nil, err
		}
		opt.Serial = s
	}
	if opt.Name == "" {
		opt.Name = "application"
		if len(rep.Roots) == 1 {
			if n := path.Base(strings.ReplaceAll(rep.Roots[0], "\\", "/")); n != "." && n != "/" && n != "" {
				opt.Name = n
			}
		}
	}
	vulnCount := 0
	for _, f := range rep.Findings {
		if f.QuantumVulnerable {
			vulnCount++
		}
	}
	bom := &BOM{
		Schema: "http://cyclonedx.org/schema/bom-1.7.schema.json", BomFormat: "CycloneDX", SpecVersion: SpecVersion,
		SerialNumber: opt.Serial, Version: 1,
		Metadata: Metadata{
			Timestamp:  opt.Timestamp.UTC().Format(time.RFC3339),
			Lifecycles: []Phase{{Phase: "discovery"}},
			Tools: Tools{Components: []Component{{Type: "application", Name: "pql", Version: ToolVersion,
				Description: "pql scan / pql cbom (post-quantum migration scanner)"}}},
			Component: Component{Type: "application", BomRef: "app", Name: opt.Name},
			Properties: []Property{
				{Name: "pql:scanFormat", Value: rep.Format},
				{Name: "pql:findings", Value: strconv.Itoa(len(rep.Findings))},
				{Name: "pql:quantumVulnerableFindings", Value: strconv.Itoa(vulnCount)},
			},
		},
		Components: []Component{},
	}
	b := &builder{bom: bom, algIdx: map[string]int{}, refs: map[string]bool{"app": true}, vulnByRef: map[string]bool{}}

	type proto struct {
		typ, file string
		version   string
		vuln      bool
		suites    map[string]map[string]bool
		related   map[string]bool
		occ       []Occurrence
	}
	protos := map[string]*proto{}
	var protoOrder []string
	libs := map[string]int{}
	var libRefs []string
	certs := map[string]bool{}

	for _, f := range rep.Findings {
		if f.Line < 0 {
			// CycloneDX 1.7 occurrences.line has minimum 0; a --from report could carry anything.
			return nil, fmt.Errorf("pql cbom: %s: negative line %d in scan report", f.File, f.Line)
		}
		switch {
		case f.Kind == "manifest" && f.Library != nil:
			ref := "lib/" + f.Library.Ecosystem + "/" + f.Library.Name
			if i, ok := libs[ref]; ok {
				c := &bom.Components[i]
				c.Evidence.Occurrences = append(c.Evidence.Occurrences, Occurrence{Location: f.File, Line: f.Line})
				continue
			}
			b.refs[ref] = true
			libs[ref] = len(bom.Components)
			libRefs = append(libRefs, ref)
			bom.Components = append(bom.Components, Component{
				Type: "library", BomRef: ref, Name: f.Library.Name, Version: f.Library.Version, Purl: purl(f.Library),
				Description: "provides " + f.Algorithm,
				Evidence:    &Evidence{Occurrences: []Occurrence{{Location: f.File, Line: f.Line}}},
				Properties: []Property{
					boolProp("pql:quantumVulnerable", f.QuantumVulnerable),
					{Name: "pql:ecosystem", Value: f.Library.Ecosystem},
				},
			})

		case f.Kind == "certificate" && f.Cert != nil:
			if !sha256Hex.MatchString(f.Cert.SHA256) {
				return nil, fmt.Errorf("pql cbom: %s:%d: certificate finding without a SHA-256 fingerprint", f.File, f.Line)
			}
			if certs[f.Cert.SHA256] {
				continue
			}
			certs[f.Cert.SHA256] = true
			keyRef := b.algorithm(f.Algorithm, f.Param, scan.UseSignature)
			rel := []Related{{Type: "publicKey", Ref: keyRef}}
			if f.Cert.SigAlgorithm != "" && f.Cert.SigAlgorithm != "unknown" {
				rel = append(rel, Related{Type: "signatureAlgorithm", Ref: b.algorithm(f.Cert.SigAlgorithm, "", scan.UseSignature)})
			}
			ext := strings.TrimPrefix(path.Ext(f.File), ".")
			name := f.Cert.Subject
			if name == "" {
				name = "certificate " + f.Cert.SHA256[:16]
			}
			bom.Components = append(bom.Components, Component{
				Type: "cryptographic-asset", BomRef: b.unique("crypto/certificate/" + f.Cert.SHA256[:16]), Name: name,
				CryptoProperties: &CryptoProperties{AssetType: "certificate", CertificateProperties: &CertificateProperties{
					SerialNumber: f.Cert.Serial, SubjectName: f.Cert.Subject, IssuerName: f.Cert.Issuer,
					NotValidBefore: f.Cert.NotBefore, NotValidAfter: f.Cert.NotAfter,
					CertificateFormat: "X.509", CertificateFileExtension: ext,
					Fingerprint:                &Hash{Alg: "SHA-256", Content: f.Cert.SHA256},
					RelatedCryptographicAssets: rel,
				}},
				Evidence:   &Evidence{Occurrences: []Occurrence{{Location: f.File, Line: f.Line, AdditionalContext: f.Cert.Format}}},
				Properties: []Property{boolProp("pql:quantumVulnerable", f.QuantumVulnerable)},
			})

		case f.Kind == "key" || f.Kind == "ssh-key" || f.Kind == "jwks":
			algRef := b.algorithm(f.Algorithm, f.Param, f.Use)
			typ := "public-key"
			switch {
			case f.Use == scan.UsePrivateKey && f.Algorithm != "" && strings.HasPrefix(f.Algorithm, "HS"):
				typ = "secret-key"
			case f.Use == scan.UsePrivateKey:
				typ = "private-key"
			}
			format := map[string]string{"key": "PEM", "ssh-key": "OpenSSH", "jwks": "JWK"}[f.Kind]
			if f.Rule == "ssh.private-key" {
				format = "OpenSSH"
			}
			size, _ := strconv.Atoi(f.Param)
			bom.Components = append(bom.Components, Component{
				Type: "cryptographic-asset", BomRef: b.unique(fmt.Sprintf("crypto/%s/%s:%d", typ, f.File, f.Line)),
				Name: assetName(f.Algorithm, f.Param) + " " + typ,
				CryptoProperties: &CryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: &RelatedMaterial{
					Type: typ, Size: size, Format: format,
					RelatedCryptographicAssets: []Related{{Type: "algorithm", Ref: algRef}},
				}},
				Evidence:   &Evidence{Occurrences: []Occurrence{{Location: f.File, Line: f.Line, AdditionalContext: f.Detail}}},
				Properties: []Property{boolProp("pql:quantumVulnerable", f.QuantumVulnerable)},
			})

		case f.Kind == "tls-config" || f.Kind == "ssh-config":
			typ := "tls"
			if f.Kind == "ssh-config" {
				typ = "ssh"
			}
			key := typ + "\x00" + f.File
			p := protos[key]
			if p == nil {
				p = &proto{typ: typ, file: f.File, suites: map[string]map[string]bool{}, related: map[string]bool{}}
				protos[key] = p
				protoOrder = append(protoOrder, key)
			}
			p.occ = append(p.occ, Occurrence{Location: f.File, Line: f.Line, AdditionalContext: f.Use + "; " + f.Algorithm})
			if f.QuantumVulnerable {
				p.vuln = true
			}
			if f.Use == scan.UseProtocol {
				v := strings.TrimPrefix(f.Algorithm, "TLS ")
				if p.version == "" || v < p.version {
					p.version = v
				}
				continue
			}
			ref := b.algorithm(f.Algorithm, f.Param, f.Use)
			b.occur(ref, f)
			p.related[ref] = true
			if typ == "tls" && f.Rule == "tls.ciphers" {
				for _, s := range strings.Split(f.Suite, ", ") {
					s = strings.TrimSuffix(strings.TrimSpace(s), " (static RSA key transport)")
					if s == "" {
						continue
					}
					if p.suites[s] == nil {
						p.suites[s] = map[string]bool{}
					}
					p.suites[s][ref] = true
				}
			}

		default: // source, jwt and configuration findings
			ref := b.algorithm(f.Algorithm, f.Param, f.Use)
			b.occur(ref, f)
		}
	}

	for _, key := range protoOrder {
		p := protos[key]
		pp := &ProtocolProperties{Type: p.typ, Version: p.version}
		names := make([]string, 0, len(p.suites))
		for s := range p.suites {
			names = append(names, s)
		}
		sort.Strings(names)
		for _, s := range names {
			cs := CipherSuite{Name: s}
			for r := range p.suites[s] {
				cs.Algorithms = append(cs.Algorithms, r)
			}
			sort.Strings(cs.Algorithms)
			pp.CipherSuites = append(pp.CipherSuites, cs)
		}
		rel := make([]string, 0, len(p.related))
		for r := range p.related {
			rel = append(rel, r)
		}
		sort.Strings(rel)
		for _, r := range rel {
			pp.RelatedCryptographicAssets = append(pp.RelatedCryptographicAssets, Related{Type: "algorithm", Ref: r})
		}
		name := strings.ToUpper(p.typ) + " (" + p.file + ")"
		bom.Components = append(bom.Components, Component{
			Type: "cryptographic-asset", BomRef: b.unique("crypto/protocol/" + p.typ + "/" + p.file), Name: name,
			CryptoProperties: &CryptoProperties{AssetType: "protocol", ProtocolProperties: pp},
			Evidence:         &Evidence{Occurrences: p.occ},
			Properties:       []Property{boolProp("pql:quantumVulnerable", p.vuln)},
		})
	}

	// Algorithm components: record every use seen.
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != "algorithm" || c.Evidence == nil {
			continue
		}
		uses := map[string]bool{}
		for _, o := range c.Evidence.Occurrences {
			uses[strings.SplitN(o.AdditionalContext, ";", 2)[0]] = true
		}
		var u []string
		for k := range uses {
			u = append(u, k)
		}
		sort.Strings(u)
		c.Properties = append(c.Properties, Property{Name: "pql:uses", Value: strings.Join(u, ",")})
	}

	if len(libRefs) > 0 {
		sort.Strings(libRefs)
		bom.Dependencies = []Dependency{{Ref: "app", DependsOn: libRefs}}
	}
	return bom, nil
}

// ---------- command line ----------

const usage = `Usage: pql cbom [--from SCAN.json] [--name NAME] [-o OUT] [--exclude NAME]... [PATH...]

Writes a CycloneDX 1.7 Cryptography Bill of Materials (JSON). The input is either a report from
"pql scan --format json" (--from, "-" for stdin) or a fresh scan of PATH (default ".").

  --from SCAN.json   read a pql-scan/v1 report instead of scanning
  --name NAME        name of the application in metadata.component (default: the scanned folder)
  -o OUT             write to OUT instead of stdout
  --exclude NAME     passed to the scan (repeatable)

Exit status: 0 ok, 1 error, 2 usage error.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// Main runs `pql cbom` (args exclude the command name) and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	return run(args, os.Stdin, stdout, stderr)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	name := fs.String("name", "", "")
	out := fs.String("o", "-", "")
	fs.StringVar(out, "out", "-", "")
	var exclude multi
	fs.Var(&exclude, "exclude", "")
	help := fs.Bool("h", false, "")
	fs.BoolVar(help, "help", false, "")
	pos, err := scan.ParseArgs(fs, args)
	if err != nil {
		fmt.Fprintf(stderr, "pql cbom: %v\n%s", err, usage)
		return 2
	}
	if *help {
		fmt.Fprint(stderr, usage)
		return 0
	}
	var rep *scan.Report
	if *from != "" {
		if len(pos) > 0 {
			fmt.Fprintf(stderr, "pql cbom: give --from or PATH, not both\n%s", usage)
			return 2
		}
		var data []byte
		if *from == "-" {
			data, err = io.ReadAll(io.LimitReader(stdin, 256<<20))
		} else {
			data, err = os.ReadFile(*from)
		}
		if err != nil {
			fmt.Fprintln(stderr, "pql cbom:", err)
			return 1
		}
		rep = &scan.Report{}
		if err := json.Unmarshal(data, rep); err != nil {
			fmt.Fprintln(stderr, "pql cbom: reading scan report:", err)
			return 1
		}
	} else {
		if len(pos) == 0 {
			pos = []string{"."}
		}
		if rep, err = scan.Scan(pos, scan.Options{Exclude: exclude}); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	bom, err := Build(rep, Options{Name: *name})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	b, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "pql cbom:", err)
		return 1
	}
	if err := scan.WriteOut(*out, append(b, '\n'), stdout); err != nil {
		fmt.Fprintln(stderr, "pql cbom:", err)
		return 1
	}
	return 0
}
