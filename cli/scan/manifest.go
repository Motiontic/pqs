package scan

import (
	"encoding/json"
	"regexp"
	"strings"
)

// lib describes a dependency that brings classical public-key cryptography (or post-quantum).
type lib struct {
	alg  string // what it provides, as a short description
	vuln bool
}

// Known crypto libraries per ecosystem. General-purpose toolkits that offer both classical and
// post-quantum algorithms (pyca cryptography, golang.org/x/crypto) are left to the source rules,
// which see what the code actually calls.
var npmLibs = map[string]lib{
	"jsonwebtoken":        {"JWS RS*/ES*/PS*/HS* (RSA, ECDSA)", true},
	"jose":                {"JOSE (RSA, ECDSA, EdDSA, ECDH-ES)", true},
	"node-jose":           {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"jwks-rsa":            {"JWKS RSA keys", true},
	"jwk-to-pem":          {"JWK RSA/EC keys", true},
	"passport-jwt":        {"JWT (RSA, ECDSA)", true},
	"express-jwt":         {"JWT (RSA, ECDSA)", true},
	"node-rsa":            {"RSA", true},
	"node-forge":          {"RSA, X.509", true},
	"elliptic":            {"ECDSA, ECDH", true},
	"eccrypto":            {"ECIES, ECDSA (secp256k1)", true},
	"secp256k1":           {"ECDSA secp256k1", true},
	"@noble/curves":       {"ECDSA, EdDSA, ECDH", true},
	"@noble/secp256k1":    {"ECDSA secp256k1", true},
	"@noble/ed25519":      {"Ed25519", true},
	"tweetnacl":           {"X25519, Ed25519", true},
	"libsodium-wrappers":  {"X25519, Ed25519", true},
	"ssh2":                {"SSH (RSA, ECDSA, Ed25519, ECDH)", true},
	"openpgp":             {"OpenPGP (RSA, ECC)", true},
	"@peculiar/x509":      {"X.509 (RSA, ECDSA)", true},
	"@noble/post-quantum": {"ML-KEM, ML-DSA, SLH-DSA", false},
	"bcrypt":              {"bcrypt", false},
	"bcryptjs":            {"bcrypt", false},
	"argon2":              {"Argon2", false},
	"crypto-js":           {"AES, SHA-2, HMAC", false},
}

var pyLibs = map[string]lib{
	"pyjwt":         {"JWS RS*/ES*/PS*/HS* (RSA, ECDSA)", true},
	"python-jose":   {"JOSE (RSA, ECDSA)", true},
	"jwcrypto":      {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"authlib":       {"JOSE/OAuth (RSA, ECDSA)", true},
	"josepy":        {"JOSE (RSA, ECDSA)", true},
	"rsa":           {"RSA", true},
	"ecdsa":         {"ECDSA", true},
	"pycryptodome":  {"RSA, ECC, DSA", true},
	"pycryptodomex": {"RSA, ECC, DSA", true},
	"pycrypto":      {"RSA, DSA", true},
	"paramiko":      {"SSH (RSA, ECDSA, Ed25519, ECDH)", true},
	"pyopenssl":     {"TLS/X.509 (RSA, ECDSA)", true},
	"m2crypto":      {"RSA, ECDSA, TLS", true},
	"pynacl":        {"X25519, Ed25519", true},
	"pqcrypto":      {"ML-KEM, ML-DSA", false},
	"liboqs-python": {"ML-KEM, ML-DSA", false},
	"bcrypt":        {"bcrypt", false},
}

var goLibs = map[string]lib{
	"github.com/golang-jwt/jwt":              {"JWS RS*/ES*/PS*/HS* (RSA, ECDSA)", true},
	"github.com/dgrijalva/jwt-go":            {"JWS RS*/ES*/PS*/HS* (RSA, ECDSA)", true},
	"github.com/lestrrat-go/jwx":             {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"github.com/go-jose/go-jose":             {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"gopkg.in/square/go-jose":                {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"gopkg.in/go-jose/go-jose":               {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"github.com/square/go-jose":              {"JOSE (RSA, ECDSA, ECDH-ES)", true},
	"github.com/cloudflare/circl":            {"ML-KEM, ML-DSA, X-Wing", false},
	"github.com/open-quantum-safe/liboqs-go": {"ML-KEM, ML-DSA", false},
}

func isManifest(base string) bool {
	switch base {
	case "package.json", "pyproject.toml", "Pipfile", "go.mod":
		return true
	}
	return (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints")) && strings.HasSuffix(base, ".txt")
}

func normPy(n string) string {
	n = strings.ToLower(n)
	if i := strings.IndexByte(n, '['); i >= 0 {
		n = n[:i]
	}
	return strings.NewReplacer("_", "-", ".", "-").Replace(n)
}

func goLib(mod string) (string, lib, bool) {
	for p, l := range goLibs {
		if mod == p || strings.HasPrefix(mod, p+"/") || strings.HasPrefix(mod, p+".") {
			return p, l, true
		}
	}
	return "", lib{}, false
}

var (
	pyReqLine    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[^\]]*\])?)\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([^\s;#,]+))?`)
	pyQuotedDep  = regexp.MustCompile(`^\s*["']([A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[^\]]*\])?)\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([^"';,\s]+))?`)
	pyAssignDep  = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*=\s*["{]`)
	pyVersionVal = regexp.MustCompile(`^\s*[A-Za-z0-9_.\-]+\s*=\s*"(?:==)?([0-9][^"]*)"`)
	goRequire    = regexp.MustCompile(`^\s*(?:require\s+)?([a-zA-Z0-9][\w.\-]*\.[a-z]{2,}/[\w.\-/~]+)\s+(v[0-9][\w.\-+]*)`)
)

func scanManifest(tf *textFile) []Finding {
	var out []Finding
	add := func(line int, eco, name, version string, l lib) {
		f := Finding{
			File: tf.rel, Line: line, Kind: "manifest", Algorithm: l.alg, Use: UseDependency,
			QuantumVulnerable: l.vuln, Rule: "manifest." + eco, Evidence: redact(tf.lines[line-1]),
			Library: &Library{Ecosystem: eco, Name: name, Version: version},
		}
		out = append(out, f)
	}
	switch {
	case tf.base == "package.json":
		var pkg map[string]json.RawMessage
		if json.Unmarshal(tf.data, &pkg) != nil {
			return nil
		}
		for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			var deps map[string]string
			if raw, ok := pkg[sec]; !ok || json.Unmarshal(raw, &deps) != nil {
				continue
			}
			for name, ver := range deps {
				l, ok := npmLibs[name]
				if !ok {
					continue
				}
				line := 1
				if loc := regexp.MustCompile(`"` + regexp.QuoteMeta(name) + `"\s*:`).FindIndex(tf.data); loc != nil {
					line = lineOf(tf.data, loc[0])
				}
				add(line, "npm", name, ver, l)
			}
		}
	case tf.base == "go.mod":
		for i, line := range tf.lines {
			if m := goRequire.FindStringSubmatch(line); m != nil && !strings.Contains(line, "=>") {
				if _, l, ok := goLib(m[1]); ok {
					add(i+1, "golang", m[1], m[2], l)
				}
			}
		}
	case tf.base == "pyproject.toml" || tf.base == "Pipfile":
		for i, line := range tf.lines {
			name, ver := "", ""
			if m := pyQuotedDep.FindStringSubmatch(line); m != nil {
				name = m[1]
				if m[2] == "==" || m[2] == "===" {
					ver = m[3]
				}
			} else if m := pyAssignDep.FindStringSubmatch(line); m != nil {
				name = m[1]
				if v := pyVersionVal.FindStringSubmatch(line); v != nil {
					ver = v[1]
				}
			}
			if l, ok := pyLibs[normPy(name)]; ok && name != "" {
				add(i+1, "pypi", normPy(name), ver, l)
			}
		}
	default: // requirements*.txt, constraints*.txt
		for i, line := range tf.lines {
			t := strings.TrimSpace(line)
			if t == "" || t[0] == '#' || t[0] == '-' {
				continue
			}
			if m := pyReqLine.FindStringSubmatch(line); m != nil {
				if l, ok := pyLibs[normPy(m[1])]; ok {
					ver := ""
					if m[2] == "==" || m[2] == "===" {
						ver = m[3]
					}
					add(i+1, "pypi", normPy(m[1]), ver, l)
				}
			}
		}
	}
	return out
}
