package scan

import (
	"regexp"
	"strings"
)

// hit is what a rule reports for one match; the scanner adds file, line and classification.
type hit struct {
	alg, param, use, detail string
}

type rule struct {
	id       string
	langs    string // "node python go" subset; "*" for all
	re       *regexp.Regexp
	fallback bool // only applied when no other rule matched the line
	fn       func(m []string, w window) []hit
}

// window gives a rule the matched line and a few lines after it (multi-line calls such as
// generateKeyPairSync('rsa', {\n modulusLength: 2048 })).
type window struct {
	line string
	near string // the line and the next 6 lines
}

func one(alg, use string) func([]string, window) []hit {
	return func([]string, window) []hit { return []hit{{alg: alg, use: use}} }
}

var (
	modulusRe   = regexp.MustCompile(`modulusLength\s*:\s*(\d{3,5})`)
	namedCurve  = regexp.MustCompile(`namedCurve\s*:\s*['"` + "`" + `]([\w-]+)`)
	keySizeRe   = regexp.MustCompile(`key_size\s*=\s*(\d{3,5})`)
	pyCurveRe   = regexp.MustCompile(`ec\.(SECP256R1|SECP384R1|SECP521R1|SECP256K1)`)
	goCurveRe   = regexp.MustCompile(`elliptic\.(P256|P384|P521)\(\)`)
	q           = "['\"`]"
	jwsAlgNames = `RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512|RSA-OAEP-256|RSA-OAEP|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?|ML-DSA-44|ML-DSA-65|ML-DSA-87`
)

func nodeKeyType(t string) (string, string) {
	switch strings.ToLower(t) {
	case "rsa":
		return "RSA", ""
	case "rsa-pss":
		return "RSASSA-PSS", ""
	case "dsa":
		return "DSA", ""
	case "ec":
		return "EC", ""
	case "ed25519":
		return "Ed25519", ""
	case "ed448":
		return "Ed448", ""
	case "x25519":
		return "X25519", ""
	case "x448":
		return "X448", ""
	case "dh":
		return "DH", ""
	case "ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
		return strings.ToUpper(t), ""
	}
	if strings.HasPrefix(strings.ToLower(t), "slh-dsa") {
		return "SLH-DSA", strings.ToUpper(t)
	}
	return "", ""
}

// jwsHit maps a JWS/JWE algorithm name to a finding.
func jwsHit(name string) hit {
	switch {
	case strings.HasPrefix(name, "ECDH-ES"):
		return hit{alg: "ECDH-ES", use: UseKeyExch, detail: "JWE alg " + name}
	case name == "RSA-OAEP" || name == "RSA-OAEP-256" || name == "RSA1_5":
		return hit{alg: name, use: UseEncryption, detail: "JWE/Web Crypto alg " + name}
	case strings.HasPrefix(name, "HS"):
		return hit{alg: name, use: UseMAC, detail: "JWS alg " + name}
	}
	return hit{alg: name, use: UseSignature, detail: "JWS alg " + name}
}

var aesNameRe = regexp.MustCompile(`^(?:id-)?aes-?_?(128|192|256)(?:[-_]?(gcm|cbc|ctr|ccm|ecb|cfb|ofb|ocb|xts|wrap))?`)

func cipherName(s string) string {
	l := strings.ToLower(s)
	if m := aesNameRe.FindStringSubmatch(l); m != nil {
		if m[2] == "" {
			return "AES-" + m[1]
		}
		return "AES-" + m[1] + "-" + strings.ToUpper(m[2])
	}
	switch {
	case strings.HasPrefix(l, "chacha20"):
		return "ChaCha20-Poly1305"
	case strings.HasPrefix(l, "des-ede3"), strings.HasPrefix(l, "des3"), l == "3des":
		return "3DES"
	case strings.HasPrefix(l, "des"):
		return "DES"
	case strings.HasPrefix(l, "rc4"):
		return "RC4"
	case strings.HasPrefix(l, "bf"), strings.HasPrefix(l, "blowfish"):
		return "Blowfish"
	}
	return ""
}

func hashName(s string) string {
	l := strings.ToLower(strings.ReplaceAll(s, "_", "-"))
	switch l {
	case "md5":
		return "MD5"
	case "sha1", "sha-1":
		return "SHA-1"
	case "sha224", "sha-224":
		return "SHA-224"
	case "sha256", "sha-256":
		return "SHA-256"
	case "sha384", "sha-384":
		return "SHA-384"
	case "sha512", "sha-512":
		return "SHA-512"
	case "sha3-256":
		return "SHA3-256"
	case "sha3-384":
		return "SHA3-384"
	case "sha3-512":
		return "SHA3-512"
	}
	return ""
}

var sourceRules = []rule{
	// ---- Node: node:crypto and Web Crypto ----
	{id: "node.generateKeyPair", langs: "node", re: regexp.MustCompile(`generateKeyPair(?:Sync)?\s*\(\s*` + q + `([\w-]+)` + q), fn: func(m []string, w window) []hit {
		alg, param := nodeKeyType(m[1])
		if alg == "" {
			return nil
		}
		if alg == "RSA" || alg == "RSASSA-PSS" || alg == "DSA" {
			if mm := modulusRe.FindStringSubmatch(w.near); mm != nil {
				param = mm[1]
			}
		}
		if alg == "EC" {
			if mm := namedCurve.FindStringSubmatch(w.near); mm != nil {
				alg = withCurve("EC", mm[1])
			}
		}
		return []hit{{alg: alg, param: param, use: UseKeyGen}}
	}},
	{id: "node.createECDH", langs: "node", re: regexp.MustCompile(`createECDH\s*\(\s*` + q + `([\w-]+)` + q), fn: func(m []string, w window) []hit {
		return []hit{{alg: withCurve("ECDH", m[1]), use: UseKeyExch, detail: "curve " + m[1]}}
	}},
	{id: "node.diffieHellman", langs: "node", re: regexp.MustCompile(`\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(`), fn: one("DH", UseKeyExch)},
	{id: "node.diffieHellmanFn", langs: "node", re: regexp.MustCompile(`\bcrypto\.diffieHellman\s*\(`), fn: one("ECDH", UseKeyExch)},
	{id: "node.publicEncrypt", langs: "node", re: regexp.MustCompile(`\b(publicEncrypt|privateDecrypt)\s*\(`), fn: func(m []string, w window) []hit {
		if strings.Contains(w.near, "RSA_PKCS1_PADDING") {
			return []hit{{alg: "RSA-PKCS1v1.5", use: UseEncryption, detail: m[1] + " with PKCS#1 v1.5 padding"}}
		}
		return []hit{{alg: "RSA-OAEP", use: UseEncryption, detail: m[1] + " (OAEP padding)"}}
	}},
	{id: "node.privateEncrypt", langs: "node", re: regexp.MustCompile(`\b(privateEncrypt|publicDecrypt)\s*\(`), fn: one("RSASSA-PKCS1-v1_5", UseSignature)},
	{id: "node.createSign", langs: "node", re: regexp.MustCompile(`\bcreate(Sign|Verify)\s*\(\s*` + q + `([\w-]+)` + q), fn: func(m []string, w window) []hit {
		a := strings.ToUpper(m[2])
		alg := "RSA/ECDSA"
		switch {
		case strings.Contains(a, "RSA-PSS"):
			alg = "RSASSA-PSS"
		case strings.HasPrefix(a, "RSA"):
			alg = "RSASSA-PKCS1-v1_5"
		case strings.Contains(a, "ECDSA"):
			alg = "ECDSA"
		case strings.Contains(a, "DSA"):
			alg = "DSA"
		}
		return []hit{{alg: alg, use: UseSignature, detail: "create" + m[1] + "('" + m[2] + "')"}}
	}},
	{id: "node.createCipheriv", langs: "node", re: regexp.MustCompile(`\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*` + q + `([\w-]+)` + q), fn: func(m []string, w window) []hit {
		if c := cipherName(m[1]); c != "" {
			return []hit{{alg: c, use: UseSymmetric}}
		}
		return nil
	}},
	{id: "node.createHash", langs: "node", re: regexp.MustCompile(`\bcreate(Hash|Hmac)\s*\(\s*` + q + `([\w-]+)` + q), fn: func(m []string, w window) []hit {
		h := hashName(m[2])
		if h == "" {
			return nil
		}
		if m[1] == "Hmac" {
			return []hit{{alg: "HMAC-" + h, use: UseMAC}}
		}
		return []hit{{alg: h, use: UseHash}}
	}},
	{id: "node.webcrypto", langs: "node", re: regexp.MustCompile(`name\s*:\s*` + q + `(RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)` + q), fn: func(m []string, w window) []hit {
		switch m[1] {
		case "RSASSA-PKCS1-v1_5":
			return []hit{{alg: "RSASSA-PKCS1-v1_5", use: UseSignature, detail: "Web Crypto"}}
		case "RSA-PSS":
			return []hit{{alg: "RSASSA-PSS", use: UseSignature, detail: "Web Crypto"}}
		case "ECDSA", "Ed25519":
			return []hit{{alg: m[1], use: UseSignature, detail: "Web Crypto"}}
		}
		return []hit{{alg: m[1], use: UseKeyExch, detail: "Web Crypto"}}
	}},
	{id: "node.tlsCurve", langs: "node", re: regexp.MustCompile(`ecdhCurve\s*:\s*` + q + `([^'"` + "`" + `]+)` + q), fn: func(m []string, w window) []hit {
		return groupHits(m[1])
	}},

	// ---- Python: pyca cryptography, PyCryptodome, python-rsa, hashlib ----
	{id: "py.rsa.generate", langs: "python", re: regexp.MustCompile(`\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|\brsa\.newkeys\s*\(`), fn: func(m []string, w window) []hit {
		p := ""
		if mm := keySizeRe.FindStringSubmatch(w.near); mm != nil {
			p = mm[1]
		} else if mm := regexp.MustCompile(`(?:RSA\.generate|rsa\.newkeys)\s*\(\s*(\d{3,5})`).FindStringSubmatch(w.line); mm != nil {
			p = mm[1]
		}
		return []hit{{alg: "RSA", param: p, use: UseKeyGen}}
	}},
	{id: "py.ec.generate", langs: "python", re: regexp.MustCompile(`\bec\.generate_private_key\s*\(`), fn: func(m []string, w window) []hit {
		alg := "EC"
		if mm := pyCurveRe.FindStringSubmatch(w.near); mm != nil {
			alg = withCurve("EC", mm[1])
		}
		return []hit{{alg: alg, use: UseKeyGen}}
	}},
	{id: "py.ecdsa", langs: "python", re: regexp.MustCompile(`\bec\.ECDSA\s*\(`), fn: one("ECDSA", UseSignature)},
	{id: "py.ecdh", langs: "python", re: regexp.MustCompile(`\bec\.ECDH\s*\(`), fn: func(m []string, w window) []hit {
		alg := "ECDH"
		if mm := pyCurveRe.FindStringSubmatch(w.near); mm != nil {
			alg = withCurve("ECDH", mm[1])
		}
		return []hit{{alg: alg, use: UseKeyExch}}
	}},
	{id: "py.oaep", langs: "python", re: regexp.MustCompile(`\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\.new\s*\(`), fn: one("RSA-OAEP", UseEncryption)},
	{id: "py.pkcs1v15", langs: "python", re: regexp.MustCompile(`\bpadding\.PKCS1v15\s*\(|\bpkcs1_15\.new\s*\(|\bPKCS1_v1_5\.new\s*\(`), fn: func(m []string, w window) []hit {
		if strings.Contains(w.line, "encrypt") || strings.Contains(w.line, "decrypt") || strings.Contains(w.line, "Cipher") {
			return []hit{{alg: "RSA-PKCS1v1.5", use: UseEncryption}}
		}
		return []hit{{alg: "RSASSA-PKCS1-v1_5", use: UseSignature}}
	}},
	{id: "py.pss", langs: "python", re: regexp.MustCompile(`\bpadding\.PSS\s*\(|\bpss\.new\s*\(`), fn: one("RSASSA-PSS", UseSignature)},
	{id: "py.dh", langs: "python", re: regexp.MustCompile(`\bdh\.generate_parameters\s*\(|\bDHParameterNumbers\s*\(`), fn: one("DH", UseKeyExch)},
	{id: "py.dsa", langs: "python", re: regexp.MustCompile(`\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(`), fn: one("DSA", UseKeyGen)},
	{id: "py.ed25519", langs: "python", re: regexp.MustCompile(`\bEd25519PrivateKey\b|\bEd25519PublicKey\b`), fn: one("Ed25519", UseSignature)},
	{id: "py.ed448", langs: "python", re: regexp.MustCompile(`\bEd448PrivateKey\b|\bEd448PublicKey\b`), fn: one("Ed448", UseSignature)},
	{id: "py.x25519", langs: "python", re: regexp.MustCompile(`\bX25519PrivateKey\b|\bX25519PublicKey\b`), fn: one("X25519", UseKeyExch)},
	{id: "py.x448", langs: "python", re: regexp.MustCompile(`\bX448PrivateKey\b|\bX448PublicKey\b`), fn: one("X448", UseKeyExch)},
	{id: "py.mlkem", langs: "python", re: regexp.MustCompile(`\bMLKEM(512|768|1024)\w*`), fn: func(m []string, w window) []hit {
		return []hit{{alg: "ML-KEM-" + m[1], use: UseKeyExch}}
	}},
	{id: "py.mldsa", langs: "python", re: regexp.MustCompile(`\bMLDSA(44|65|87)\w*`), fn: func(m []string, w window) []hit {
		return []hit{{alg: "ML-DSA-" + m[1], use: UseSignature}}
	}},
	{id: "py.hashlib", langs: "python", re: regexp.MustCompile(`\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\(`), fn: func(m []string, w window) []hit {
		return []hit{{alg: hashName(m[1]), use: UseHash}}
	}},
	{id: "py.aes", langs: "python", re: regexp.MustCompile(`\balgorithms\.AES(?:128|256)?\s*\(|\bAESGCM\s*\(|\bAES\.new\s*\(`), fn: func(m []string, w window) []hit {
		if strings.Contains(w.line, "AESGCM") || strings.Contains(w.line, "GCM") {
			return []hit{{alg: "AES-256-GCM", use: UseSymmetric, detail: "key size not visible; GCM"}}
		}
		return []hit{{alg: "AES-256", use: UseSymmetric, detail: "key size not visible"}}
	}},

	// ---- Go: crypto/* ----
	{id: "go.rsa.GenerateKey", langs: "go", re: regexp.MustCompile(`\brsa\.GenerateKey\s*\(`), fn: func(m []string, w window) []hit {
		p := ""
		if mm := regexp.MustCompile(`rsa\.GenerateKey\s*\([^,]*,\s*(\d{3,5})`).FindStringSubmatch(w.line); mm != nil {
			p = mm[1]
		}
		return []hit{{alg: "RSA", param: p, use: UseKeyGen}}
	}},
	{id: "go.rsa.OAEP", langs: "go", re: regexp.MustCompile(`\brsa\.(EncryptOAEP|DecryptOAEP)\s*\(`), fn: one("RSA-OAEP", UseEncryption)},
	{id: "go.rsa.PKCS1enc", langs: "go", re: regexp.MustCompile(`\brsa\.(EncryptPKCS1v15|DecryptPKCS1v15(?:SessionKey)?)\s*\(`), fn: one("RSA-PKCS1v1.5", UseEncryption)},
	{id: "go.rsa.PKCS1sig", langs: "go", re: regexp.MustCompile(`\brsa\.(SignPKCS1v15|VerifyPKCS1v15)\s*\(`), fn: one("RSASSA-PKCS1-v1_5", UseSignature)},
	{id: "go.rsa.PSS", langs: "go", re: regexp.MustCompile(`\brsa\.(SignPSS|VerifyPSS)\s*\(`), fn: one("RSASSA-PSS", UseSignature)},
	{id: "go.ecdsa", langs: "go", re: regexp.MustCompile(`\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(`), fn: func(m []string, w window) []hit {
		alg := "ECDSA"
		if mm := goCurveRe.FindStringSubmatch(w.line); mm != nil {
			alg = withCurve("ECDSA", mm[1])
		}
		use := UseSignature
		if m[1] == "GenerateKey" {
			use = UseKeyGen
		}
		return []hit{{alg: alg, use: use}}
	}},
	{id: "go.ecdh", langs: "go", re: regexp.MustCompile(`\becdh\.(P256|P384|P521|X25519)\(\)`), fn: func(m []string, w window) []hit {
		return []hit{{alg: withCurve("ECDH", m[1]), use: UseKeyExch}}
	}},
	{id: "go.elliptic", langs: "go", fallback: true, re: regexp.MustCompile(`\belliptic\.(P224|P256|P384|P521)\(\)`), fn: func(m []string, w window) []hit {
		return []hit{{alg: withCurve("EC", m[1]), use: UseKeyGen}}
	}},
	{id: "go.ed25519", langs: "go", re: regexp.MustCompile(`\bed25519\.(GenerateKey|Sign|Verify|VerifyWithOptions|NewKeyFromSeed)\s*\(`), fn: one("Ed25519", UseSignature)},
	{id: "go.dsa", langs: "go", re: regexp.MustCompile(`\bdsa\.(GenerateKey|GenerateParameters|Sign|Verify)\s*\(`), fn: one("DSA", UseSignature)},
	{id: "go.mlkem", langs: "go", re: regexp.MustCompile(`\bmlkem\.\w*?(768|1024)\b`), fn: func(m []string, w window) []hit {
		return []hit{{alg: "ML-KEM-" + m[1], use: UseKeyExch}}
	}},
	{id: "go.mldsa", langs: "go", re: regexp.MustCompile(`\bmldsa\.(\w+)`), fn: func(m []string, w window) []hit {
		for _, p := range []string{"44", "65", "87"} {
			if strings.Contains(m[1], p) {
				return []hit{{alg: "ML-DSA-" + p, use: UseSignature}}
			}
		}
		return []hit{{alg: "ML-DSA", use: UseSignature}}
	}},
	{id: "go.jwt", langs: "go", re: regexp.MustCompile(`\bSigningMethod(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512)\b`), fn: func(m []string, w window) []hit {
		return []hit{jwsHit(m[1])}
	}},
	{id: "go.tls.curve", langs: "go", re: regexp.MustCompile(`\btls\.(CurveP256|CurveP384|CurveP521|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519)\b`), fn: func(m []string, w window) []hit {
		return groupHits(m[1])
	}},
	{id: "go.tls.suite", langs: "go", re: regexp.MustCompile(`\btls\.(TLS_\w+_WITH_\w+)\b`), fn: func(m []string, w window) []hit {
		return cipherSuiteHits(m[1])
	}},
	{id: "go.hash", langs: "go", re: regexp.MustCompile(`\b(md5|sha1|sha256|sha512|sha3)\.(New\w*|Sum\w*)\s*\(`), fn: func(m []string, w window) []hit {
		n := m[1]
		switch {
		case n == "sha3":
			return []hit{{alg: "SHA3-256", use: UseHash, detail: "sha3." + m[2]}}
		case n == "sha512" && strings.Contains(m[2], "384"):
			n = "sha384"
		case n == "sha256" && strings.Contains(m[2], "224"):
			n = "sha224"
		}
		return []hit{{alg: hashName(n), use: UseHash}}
	}},
	{id: "go.aes", langs: "go", re: regexp.MustCompile(`\baes\.NewCipher\s*\(`), fn: func(m []string, w window) []hit {
		return []hit{{alg: "AES-256", use: UseSymmetric, detail: "key size not visible"}}
	}},

	// ---- every language: JWS / JWE algorithm names in string literals ----
	{id: "any.jws", langs: "*", re: regexp.MustCompile(q + `(` + jwsAlgNames + `)` + q), fn: func(m []string, w window) []hit {
		return []hit{jwsHit(m[1])}
	}},
	{id: "any.pqs", langs: "*", re: regexp.MustCompile(q + `(PQS-DEFAULT|X-Wing)` + q), fn: func(m []string, w window) []hit {
		return []hit{{alg: "X-Wing", use: UseKeyExch, detail: "PQS suite " + m[1]}}
	}},
}

func commentLine(s, lang string) bool {
	t := strings.TrimSpace(s)
	switch lang {
	case "python":
		return strings.HasPrefix(t, "#")
	default:
		return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*")
	}
}

func scanSource(tf *textFile, lang string) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		if commentLine(line, lang) || len(line) > 4096 {
			continue
		}
		end := i + 7
		if end > len(tf.lines) {
			end = len(tf.lines)
		}
		w := window{line: line, near: strings.Join(tf.lines[i:end], "\n")}
		matched := false
		for pass := 0; pass < 2; pass++ {
			for _, r := range sourceRules {
				if r.fallback != (pass == 1) || (pass == 1 && matched) {
					continue
				}
				if r.langs != "*" && !strings.Contains(r.langs, lang) {
					continue
				}
				for _, m := range r.re.FindAllStringSubmatch(line, -1) {
					for _, h := range r.fn(m, w) {
						matched = true
						out = append(out, newFinding(tf.rel, i+1, "source", lang, r.id, h, redact(line)))
					}
				}
			}
		}
	}
	return out
}

func newFinding(file string, line int, kind, lang, ruleID string, h hit, evidence string) Finding {
	return Finding{
		File: file, Line: line, Kind: kind, Language: lang,
		Algorithm: h.alg, Param: h.param, Use: h.use,
		QuantumVulnerable: Vulnerable(h.alg),
		Rule:              ruleID, Evidence: evidence, Detail: h.detail,
	}
}
