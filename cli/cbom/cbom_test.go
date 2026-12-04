package cbom

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Motiontic/pqs/cli/scan"
)

// fixture writes a small project with every kind of finding the scanner produces.
func fixture(t *testing.T) (string, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shop")
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "shop.example.test"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(ek)
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(rk.N.Bytes()), "e": "AQAB"}}})
	files := map[string]string{
		"src/auth.js":      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst h = { alg: 'RS256' };\nconst e = crypto.createECDH('prime256v1');\nconst q = crypto.generateKeyPairSync('ml-kem-768');\n",
		"src/store.py":     "ct = pub.encrypt(m, padding.OAEP(mgf=None, algorithm=None, label=None))\n",
		"package.json":     `{"dependencies":{"jsonwebtoken":"9.0.2","@noble/curves":"^1.4.0"}}`,
		"conf/nginx.conf":  "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256;\nssl_ecdh_curve X25519MLKEM768:prime256v1;\n",
		"conf/sshd_config": "KexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\n",
		"tls/server.crt":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"tls/server.key":   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})),
		"public/jwks.json": string(jwks),
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, p8
}

func build(t *testing.T, dir string) (*BOM, []byte) {
	t.Helper()
	rep, err := scan.Scan([]string{dir}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	bom, err := Build(rep, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return bom, b
}

func find(bom *BOM, name string) *Component {
	for i := range bom.Components {
		if bom.Components[i].Name == name {
			return &bom.Components[i]
		}
	}
	return nil
}

func prop(c *Component, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestBuildStructure(t *testing.T) {
	dir, p8 := fixture(t)
	bom, raw := build(t, dir)
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.7" || bom.Version != 1 {
		t.Errorf("header: %+v", bom)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(bom.SerialNumber) {
		t.Errorf("serial %q", bom.SerialNumber)
	}
	if bom.Metadata.Component.Name != "shop" || bom.Metadata.Tools.Components[0].Name != "pql" {
		t.Errorf("metadata: %+v", bom.Metadata)
	}
	if _, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err != nil {
		t.Errorf("timestamp: %v", err)
	}
	refs := map[string]bool{"app": true}
	for _, c := range bom.Components {
		if refs[c.BomRef] {
			t.Errorf("duplicate bom-ref %s", c.BomRef)
		}
		refs[c.BomRef] = true
		if v := prop(&c, "pql:quantumVulnerable"); v != "true" && v != "false" {
			t.Errorf("%s: pql:quantumVulnerable=%q", c.Name, v)
		}
	}
	check := func(ref string) {
		if !refs[ref] {
			t.Errorf("dangling ref %s", ref)
		}
	}
	for _, c := range bom.Components {
		cp := c.CryptoProperties
		if cp == nil {
			continue
		}
		if cp.CertificateProperties != nil {
			for _, r := range cp.CertificateProperties.RelatedCryptographicAssets {
				check(r.Ref)
			}
		}
		if cp.RelatedCryptoMaterialProperties != nil {
			for _, r := range cp.RelatedCryptoMaterialProperties.RelatedCryptographicAssets {
				check(r.Ref)
			}
		}
		if cp.ProtocolProperties != nil {
			for _, s := range cp.ProtocolProperties.CipherSuites {
				for _, r := range s.Algorithms {
					check(r)
				}
			}
		}
	}

	rsa := find(bom, "RSA-2048")
	if rsa == nil || rsa.CryptoProperties.AssetType != "algorithm" || *rsa.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 0 ||
		*rsa.CryptoProperties.AlgorithmProperties.ClassicalSecurityLevel != 112 || prop(rsa, "pql:quantumVulnerable") != "true" || len(rsa.Evidence.Occurrences) == 0 {
		t.Errorf("RSA-2048: %+v", rsa)
	}
	if occ := rsa.Evidence.Occurrences[0]; occ.Location != "src/auth.js" || occ.Line != 1 {
		t.Errorf("RSA-2048 occurrence: %+v", occ)
	}
	oaep := find(bom, "RSA-OAEP")
	if oaep == nil || oaep.CryptoProperties.AlgorithmProperties.Padding != "oaep" || oaep.CryptoProperties.AlgorithmProperties.AlgorithmFamily != "RSAES-OAEP" {
		t.Errorf("RSA-OAEP: %+v", oaep)
	}
	ecdh := find(bom, "ECDH-P256")
	if ecdh == nil || ecdh.CryptoProperties.AlgorithmProperties.EllipticCurve != "nist/P-256" || ecdh.CryptoProperties.AlgorithmProperties.Primitive != "key-agree" {
		t.Errorf("ECDH-P256: %+v", ecdh)
	}
	kem := find(bom, "ML-KEM-768")
	if kem == nil || *kem.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 || prop(kem, "pql:quantumVulnerable") != "false" {
		t.Errorf("ML-KEM-768: %+v", kem)
	}
	cert := find(bom, "CN=shop.example.test")
	if cert == nil || cert.CryptoProperties.AssetType != "certificate" {
		t.Fatalf("certificate: %+v", cert)
	}
	cp := cert.CryptoProperties.CertificateProperties
	if cp.NotValidAfter != "2027-01-01T00:00:00Z" || cp.Fingerprint == nil || cp.Fingerprint.Alg != "SHA-256" || len(cp.RelatedCryptographicAssets) != 2 || cp.CertificateFileExtension != "crt" {
		t.Errorf("certificate properties: %+v", cp)
	}
	var priv, pub *Component
	for i, c := range bom.Components {
		if c.CryptoProperties != nil && c.CryptoProperties.RelatedCryptoMaterialProperties != nil {
			switch c.CryptoProperties.RelatedCryptoMaterialProperties.Type {
			case "private-key":
				priv = &bom.Components[i]
			case "public-key":
				pub = &bom.Components[i]
			}
		}
	}
	if priv == nil || priv.CryptoProperties.RelatedCryptoMaterialProperties.Format != "PEM" || pub == nil ||
		pub.CryptoProperties.RelatedCryptoMaterialProperties.Size != 2048 || pub.CryptoProperties.RelatedCryptoMaterialProperties.Format != "JWK" {
		t.Errorf("key material: %+v / %+v", priv, pub)
	}
	tls := find(bom, "TLS (conf/nginx.conf)")
	if tls == nil || tls.CryptoProperties.ProtocolProperties.Type != "tls" || tls.CryptoProperties.ProtocolProperties.Version != "1.2" ||
		len(tls.CryptoProperties.ProtocolProperties.CipherSuites) != 2 || prop(tls, "pql:quantumVulnerable") != "true" {
		t.Errorf("tls protocol: %+v", tls)
	}
	if ssh := find(bom, "SSH (conf/sshd_config)"); ssh == nil || ssh.CryptoProperties.ProtocolProperties.Type != "ssh" {
		t.Errorf("ssh protocol: %+v", ssh)
	}
	jwt := find(bom, "jsonwebtoken")
	if jwt == nil || jwt.Type != "library" || jwt.Purl != "pkg:npm/jsonwebtoken@9.0.2" || prop(jwt, "pql:quantumVulnerable") != "true" {
		t.Errorf("library: %+v", jwt)
	}
	if noble := find(bom, "@noble/curves"); noble == nil || noble.Purl != "" {
		t.Errorf("range version must not get a purl: %+v", noble)
	}
	if len(bom.Dependencies) != 1 || bom.Dependencies[0].Ref != "app" || len(bom.Dependencies[0].DependsOn) != 2 {
		t.Errorf("dependencies: %+v", bom.Dependencies)
	}
	if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(p8)[:40])) {
		t.Error("CBOM contains private key material")
	}
}

func TestBuildRejectsForeignInput(t *testing.T) {
	if _, err := Build(&scan.Report{Format: "other"}, Options{}); err == nil {
		t.Error("foreign report accepted")
	}
	if _, err := Build(nil, Options{}); err == nil {
		t.Error("nil report accepted")
	}
	short := &scan.Report{Format: scan.ReportFormat, Findings: []scan.Finding{{File: "c.pem", Line: 1, Kind: "certificate", Algorithm: "RSA", Cert: &scan.CertInfo{SHA256: "abc"}}}}
	if _, err := Build(short, Options{}); err == nil {
		t.Error("certificate without a full sha256 accepted")
	}
	// Regression: ISSUE-001 — a --from report with a negative line produced a CBOM that fails the
	// CycloneDX 1.7 schema (occurrences.line minimum 0). Found by /qa on 2026-12-04.
	neg := &scan.Report{Format: scan.ReportFormat, Findings: []scan.Finding{{File: "a.js", Line: -5, Kind: "source", Algorithm: "RSA", Use: scan.UseKeyGen}}}
	if _, err := Build(neg, Options{}); err == nil {
		t.Error("finding with a negative line accepted")
	}
}

// python returns an interpreter that has jsonschema, or "".
func python(t *testing.T) string {
	for _, p := range []string{"../../.toolchain/bin/python3", "python3"} {
		if path, err := exec.LookPath(p); err == nil {
			if exec.Command(path, "-c", "import jsonschema, referencing").Run() == nil {
				return path
			}
		}
	}
	return ""
}

// TestSchemaValidation validates the CBOM with the official CycloneDX 1.7 schema (validate.py).
// It is skipped only when no Python with jsonschema is available; make ci installs it.
func TestSchemaValidation(t *testing.T) {
	py := python(t)
	if py == "" {
		t.Skip("no python3 with jsonschema (run scripts/toolchain.sh)")
	}
	dir, _ := fixture(t)
	_, raw := build(t, dir)
	out := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(py, "validate.py", out).CombinedOutput()
	if err != nil {
		t.Fatalf("validate.py: %v\n%s", err, res)
	}
	if !strings.Contains(string(res), "valid CycloneDX 1.7") {
		t.Errorf("validate.py output: %s", res)
	}
	// The validator is live: a schema violation and a dangling ref are both rejected.
	for name, mutate := range map[string]func(string) string{
		"bad primitive": func(s string) string { return strings.Replace(s, `"primitive": "pke"`, `"primitive": "rsa"`, 1) },
		"dangling ref": func(s string) string {
			return strings.Replace(s, `"ref": "crypto/algorithm/`, `"ref": "crypto/algorithm/nope-`, 1)
		},
		"spec version": func(s string) string { return strings.Replace(s, `"specVersion": "1.7"`, `"specVersion": "1.6"`, 1) },
	} {
		bad := filepath.Join(t.TempDir(), "bad.json")
		m := mutate(string(raw))
		if m == string(raw) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if err := os.WriteFile(bad, []byte(m), 0o644); err != nil {
			t.Fatal(err)
		}
		if res, err := exec.Command(py, "validate.py", bad).CombinedOutput(); err == nil {
			t.Errorf("%s: validator accepted it: %s", name, res)
		}
	}
}

func TestCommandLine(t *testing.T) {
	dir, _ := fixture(t)
	var out, errb bytes.Buffer
	if code := run([]string{dir, "--name", "legacy-shop"}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var bom BOM
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil || bom.Metadata.Component.Name != "legacy-shop" {
		t.Errorf("cbom from path: %v %+v", err, bom.Metadata.Component)
	}
	// --from a scan report, from a file and from stdin
	rep, _ := scan.Scan([]string{dir}, scan.Options{})
	rj, _ := json.Marshal(rep)
	rf := filepath.Join(t.TempDir(), "scan.json")
	os.WriteFile(rf, rj, 0o644)
	of := filepath.Join(t.TempDir(), "bom.json")
	if code := run([]string{"--from", rf, "-o", of}, nil, &out, &errb); code != 0 {
		t.Errorf("--from file: exit %d %s", code, errb.String())
	}
	if b, err := os.ReadFile(of); err != nil || !bytes.Contains(b, []byte(`"specVersion": "1.7"`)) {
		t.Errorf("-o: %v", err)
	}
	out.Reset()
	if code := run([]string{"--from", "-"}, bytes.NewReader(rj), &out, &errb); code != 0 || !bytes.Contains(out.Bytes(), []byte(`"bomFormat": "CycloneDX"`)) {
		t.Errorf("--from -: exit %d", code)
	}
	if code := run([]string{"--from", rf, dir}, nil, &out, &errb); code != 2 {
		t.Errorf("--from and PATH: exit %d", code)
	}
	if code := run([]string{"--from", "-"}, strings.NewReader(`{"format":"x"}`), &out, &errb); code != 1 {
		t.Errorf("foreign report: exit %d", code)
	}
	if code := run([]string{"--bogus"}, nil, &out, &errb); code != 2 {
		t.Errorf("bad flag: exit %d", code)
	}
}
