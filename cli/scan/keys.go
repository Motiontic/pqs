package scan

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // only to recognise DSA keys in certificates
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// oidAlgs maps public-key algorithm OIDs that Go's x509 may not parse.
var oidAlgs = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.113549.1.1.10":   "RSASSA-PSS",
	"1.2.840.10045.2.1":       "EC",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// pubAlg classifies a parsed public key: canonical algorithm and parameter (RSA bits).
func pubAlg(pub any) (string, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return withCurve("ECDSA", k.Curve.Params().Name), ""
	case ed25519.PublicKey:
		return "Ed25519", ""
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return "X25519", ""
		}
		return "ECDH", ""
	case *dsa.PublicKey:
		return "DSA", strconv.Itoa(k.P.BitLen())
	}
	return "", ""
}

type spki struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params asn1.RawValue `asn1:"optional"`
	}
	Key asn1.BitString
}

// spkiAlg reads the algorithm OID of a SubjectPublicKeyInfo Go could not turn into a key.
func spkiAlg(der []byte) string {
	var s spki
	if _, err := asn1.Unmarshal(der, &s); err != nil {
		return ""
	}
	return oidAlgs[s.Algorithm.OID.String()]
}

type pkcs8 struct {
	Version   int
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params asn1.RawValue `asn1:"optional"`
	}
	Key []byte
}

func sigAlgName(a x509.SignatureAlgorithm, raw string) string {
	switch a {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA1WithRSA, x509.MD5WithRSA:
		return "RSASSA-PKCS1-v1_5"
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return "RSASSA-PSS"
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return "ECDSA"
	case x509.PureEd25519:
		return "Ed25519"
	case x509.DSAWithSHA1, x509.DSAWithSHA256:
		return "DSA"
	}
	if strings.Contains(raw, "ML-DSA") || strings.Contains(raw, "MLDSA") {
		return "ML-DSA"
	}
	return "unknown"
}

// certFinding builds a finding for one certificate.
func certFinding(rel string, line int, der []byte, format string) (Finding, bool) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Finding{}, false
	}
	alg, param := pubAlg(c.PublicKey)
	if alg == "" {
		alg = spkiAlg(c.RawSubjectPublicKeyInfo)
	}
	if alg == "" {
		alg = "unknown"
	}
	sum := sha256.Sum256(der)
	sigAlg := sigAlgName(c.SignatureAlgorithm, c.SignatureAlgorithm.String())
	f := Finding{
		File: rel, Line: line, Kind: "certificate", Algorithm: alg, Param: param, Use: UseCert,
		QuantumVulnerable: Vulnerable(alg) || Vulnerable(sigAlg),
		Rule:              "x509.certificate",
		Detail:            fmt.Sprintf("subject %q, signed with %s, expires %s", c.Subject.String(), c.SignatureAlgorithm, c.NotAfter.UTC().Format("2006-01-02")),
		Cert: &CertInfo{
			Subject: c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
			NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
			SigAlgorithm: sigAlg, SHA256: hex.EncodeToString(sum[:]), Format: format,
		},
	}
	if alg == "unknown" {
		f.QuantumVulnerable = Vulnerable(sigAlg)
	}
	return f, true
}

func scanDER(rel string, data []byte) []Finding {
	if f, ok := certFinding(rel, 0, data, "DER"); ok {
		return []Finding{f}
	}
	return nil
}

var pemBegin = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----`)

// scanPEM classifies every PEM block. Key bytes are parsed for their algorithm and never output.
func scanPEM(tf *textFile) []Finding {
	var out []Finding
	for _, loc := range pemBegin.FindAllIndex(tf.data, -1) {
		block, _ := pem.Decode(tf.data[loc[0]:])
		if block == nil {
			continue
		}
		line := lineOf(tf.data, loc[0])
		key := func(alg, param, use, rule, detail string) {
			if alg == "" {
				return
			}
			out = append(out, Finding{File: tf.rel, Line: line, Kind: "key", Algorithm: alg, Param: param, Use: use,
				QuantumVulnerable: Vulnerable(alg), Rule: rule, Detail: detail})
		}
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			if f, ok := certFinding(tf.rel, line, block.Bytes, "PEM"); ok {
				out = append(out, f)
			}
		case "PUBLIC KEY":
			alg, param := "", ""
			if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
				alg, param = pubAlg(pub)
			}
			if alg == "" {
				alg = spkiAlg(block.Bytes)
			}
			key(alg, param, UsePublicKey, "pem.public-key", "PEM public key")
		case "RSA PUBLIC KEY":
			if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
				key("RSA", strconv.Itoa(pub.N.BitLen()), UsePublicKey, "pem.public-key", "PEM PKCS#1 public key")
			}
		case "RSA PRIVATE KEY":
			param := ""
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				param = strconv.Itoa(k.N.BitLen())
			}
			key("RSA", param, UsePrivateKey, "pem.private-key", "PEM private key (secret material in the tree)")
		case "EC PRIVATE KEY":
			alg := "EC"
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				alg = withCurve("ECDSA", k.Curve.Params().Name)
			}
			key(alg, "", UsePrivateKey, "pem.private-key", "PEM private key (secret material in the tree)")
		case "DSA PRIVATE KEY":
			key("DSA", "", UsePrivateKey, "pem.private-key", "PEM private key (secret material in the tree)")
		case "PRIVATE KEY":
			alg, param := "", ""
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if s, ok := k.(interface{ Public() crypto.PublicKey }); ok {
					alg, param = pubAlg(s.Public())
				}
			}
			if alg == "" {
				var p pkcs8
				if _, err := asn1.Unmarshal(block.Bytes, &p); err == nil {
					alg = oidAlgs[p.Algorithm.OID.String()]
				}
			}
			key(alg, param, UsePrivateKey, "pem.private-key", "PEM private key (secret material in the tree)")
		case "OPENSSH PRIVATE KEY":
			if alg, param := opensshPrivateAlg(block.Bytes); alg != "" {
				key(alg, param, UsePrivateKey, "ssh.private-key", "OpenSSH private key (secret material in the tree)")
			}
		}
	}
	return out
}

// ---------- SSH keys ----------

var (
	sshKeyHint = regexp.MustCompile(`(?m)(?:^|\s)(?:ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA`)
	sshKeyLine = regexp.MustCompile(`(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[A-Za-z0-9+/]+=*)`)
)

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshWireAlg parses an SSH public key blob (RFC 4253 §6.6) for its algorithm and RSA size.
func sshWireAlg(blob []byte) (string, string) {
	name, rest, ok := sshString(blob)
	if !ok {
		return "", ""
	}
	h, ok := sshAlg(string(name))
	if !ok {
		return "", ""
	}
	if h.alg == "RSA" {
		if _, rest, ok = sshString(rest); ok { // e
			if n, _, ok := sshString(rest); ok {
				return "RSA", strconv.Itoa(new(big.Int).SetBytes(n).BitLen())
			}
		}
	}
	return h.alg, ""
}

func opensshPrivateAlg(b []byte) (string, string) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return "", ""
	}
	rest := b[len(magic):]
	var ok bool
	for i := 0; i < 3; i++ { // cipher, kdf, kdf options
		if _, rest, ok = sshString(rest); !ok {
			return "", ""
		}
	}
	if len(rest) < 4 {
		return "", ""
	}
	pub, _, ok := sshString(rest[4:])
	if !ok {
		return "", ""
	}
	return sshWireAlg(pub)
}

func scanSSHPublicKeys(tf *textFile) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		for _, m := range sshKeyLine.FindAllStringSubmatch(line, -1) {
			blob, err := base64.StdEncoding.DecodeString(m[2])
			if err != nil {
				continue
			}
			alg, param := sshWireAlg(blob)
			if alg == "" {
				continue
			}
			out = append(out, Finding{File: tf.rel, Line: i + 1, Kind: "ssh-key", Algorithm: alg, Param: param, Use: UsePublicKey,
				QuantumVulnerable: Vulnerable(alg), Rule: "ssh.public-key", Detail: "OpenSSH public key " + m[1]})
		}
	}
	return out
}

// ---------- JWK / JWKS ----------

type jwk struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Use string `json:"use"`
	N   string `json:"n"`
	D   string `json:"d"`
	Kid string `json:"kid"`
}

func b64uLen(s string) int {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return 0
	}
	return new(big.Int).SetBytes(b).BitLen()
}

func jwkHit(k jwk) (hit, bool) {
	var h hit
	switch k.Kty {
	case "RSA":
		h = hit{alg: "RSA", use: UseSignature}
		if k.Use == "enc" {
			h.use = UseEncryption
		}
		if n := b64uLen(k.N); n > 0 {
			h.param = strconv.Itoa(n)
		}
	case "EC":
		base := "ECDSA"
		h.use = UseSignature
		if k.Use == "enc" || strings.HasPrefix(k.Alg, "ECDH") {
			base, h.use = "ECDH", UseKeyExch
		}
		h.alg = withCurve(base, k.Crv)
	case "OKP":
		switch k.Crv {
		case "Ed25519", "Ed448":
			h = hit{alg: k.Crv, use: UseSignature}
		case "X25519", "X448":
			h = hit{alg: k.Crv, use: UseKeyExch}
		default:
			return hit{}, false
		}
	case "AKP": // draft-ietf-cose-dilithium
		if _, ok := Lookup(k.Alg); !ok {
			return hit{}, false
		}
		h = hit{alg: k.Alg, use: UseSignature}
	case "oct":
		h = hit{alg: "HS256", use: UseMAC}
		if strings.HasPrefix(k.Alg, "HS") {
			h.alg = k.Alg
		}
	default:
		return hit{}, false
	}
	if k.Alg != "" && k.Kty == "RSA" {
		if _, ok := Lookup(k.Alg); ok {
			h.alg = k.Alg
		}
	}
	h.detail = "JWK kty " + k.Kty
	if k.Alg != "" {
		h.detail += " alg " + k.Alg
	}
	if k.D != "" || k.Kty == "oct" {
		h.detail += " (contains secret key material)"
	}
	return h, true
}

// scanJWKS reads a JWK set ({"keys": [...]}) or a single JWK. ok reports whether the file was one.
func scanJWKS(tf *textFile) ([]Finding, bool) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	var keys []jwk
	if err := json.Unmarshal(tf.data, &set); err == nil && len(set.Keys) > 0 {
		keys = set.Keys
	} else {
		var k jwk
		if err := json.Unmarshal(tf.data, &k); err != nil || k.Kty == "" {
			return nil, false
		}
		keys = []jwk{k}
	}
	ktyAt := regexp.MustCompile(`"kty"\s*:`).FindAllIndex(tf.data, -1)
	var out []Finding
	for i, k := range keys {
		h, ok := jwkHit(k)
		if !ok {
			continue
		}
		line := 0
		if i < len(ktyAt) {
			line = lineOf(tf.data, ktyAt[i][0])
		}
		use := h.use
		if k.D != "" || k.Kty == "oct" {
			use = UsePrivateKey
		} else if k.Kty != "oct" {
			use = UsePublicKey
		}
		f := Finding{File: tf.rel, Line: line, Kind: "jwks", Algorithm: h.alg, Param: h.param, Use: use,
			QuantumVulnerable: Vulnerable(h.alg), Rule: "jwks.key", Detail: h.detail}
		out = append(out, f)
	}
	return out, true
}

// ---------- compact JWTs ----------

var jwtToken = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`)

// scanJWTs reads the header of every compact JWT. The token itself is never reported.
func scanJWTs(tf *textFile) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		for _, tok := range jwtToken.FindAllString(line, -1) {
			hdr, err := base64.RawURLEncoding.DecodeString(tok[:strings.IndexByte(tok, '.')])
			if err != nil {
				continue
			}
			var h struct {
				Alg string `json:"alg"`
			}
			if json.Unmarshal(hdr, &h) != nil || h.Alg == "" || h.Alg == "none" {
				continue
			}
			if _, ok := Lookup(h.Alg); !ok {
				continue
			}
			jh := jwsHit(h.Alg)
			jh.detail = "compact JWT with header alg " + h.Alg + " (token not shown)"
			out = append(out, Finding{File: tf.rel, Line: i + 1, Kind: "jwt", Algorithm: jh.alg, Use: jh.use,
				QuantumVulnerable: Vulnerable(jh.alg), Rule: "jwt.token", Detail: jh.detail})
		}
	}
	return out
}
