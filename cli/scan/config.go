package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// ---------- TLS groups and cipher suites ----------

// groupHit classifies one TLS key-exchange group name (OpenSSL, IANA or Go spelling).
func groupHit(g string) (hit, bool) {
	n := strings.ToLower(strings.Trim(g, ` "'`+"`"))
	n = strings.NewReplacer("_", "", "-", "").Replace(n)
	switch n {
	case "":
		return hit{}, false
	case "x25519mlkem768":
		return hit{alg: "X25519MLKEM768", use: UseKeyExch}, true
	case "secp256r1mlkem768", "p256mlkem768":
		return hit{alg: "SecP256r1MLKEM768", use: UseKeyExch}, true
	case "secp384r1mlkem1024", "p384mlkem1024":
		return hit{alg: "SecP384r1MLKEM1024", use: UseKeyExch}, true
	case "mlkem512", "mlkem768", "mlkem1024":
		return hit{alg: "ML-KEM-" + n[5:], use: UseKeyExch}, true
	case "x25519", "curvex25519":
		return hit{alg: "X25519", use: UseKeyExch}, true
	case "x448":
		return hit{alg: "X448", use: UseKeyExch}, true
	case "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192":
		return hit{alg: "DH", param: n[5:], use: UseKeyExch}, true
	}
	if c := curveName(n); c != "" {
		return hit{alg: "ECDH-" + c, use: UseKeyExch}, true
	}
	if strings.Contains(n, "kyber") || strings.Contains(n, "mlkem") {
		return hit{alg: "ML-KEM", use: UseKeyExch, detail: "hybrid group " + g}, true
	}
	return hit{}, false
}

func splitList(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ";")
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ':' || r == ',' || r == ' ' || r == '\t' || r == '"' || r == '\'' || r == '[' || r == ']'
	})
}

func groupHits(list string) []hit {
	var out []hit
	for _, g := range splitList(list) {
		if h, ok := groupHit(g); ok {
			h.detail = strings.TrimSpace(h.detail + " group " + g)
			out = append(out, h)
		}
	}
	return out
}

// cipherSuiteHits classifies an IANA suite name (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256).
// TLS 1.3 suites (TLS_AES_128_GCM_SHA256) carry no key exchange and give only the AEAD.
func cipherSuiteHits(name string) []hit {
	u := strings.ToUpper(name)
	i := strings.Index(u, "_WITH_")
	if i < 0 {
		if c := cipherName(strings.TrimPrefix(u, "TLS_")); c != "" {
			return []hit{{alg: c, use: UseSymmetric, detail: "suite " + name}}
		}
		return nil
	}
	kx := strings.Split(strings.TrimPrefix(u[:i], "TLS_"), "_")
	return kexAuthHits(kx, name)
}

// kexAuthHits maps key-exchange/authentication tokens (ECDHE, RSA, ECDSA, DHE, DSS ...).
func kexAuthHits(tokens []string, suite string) []hit {
	var out []hit
	add := func(alg, use string) { out = append(out, hit{alg: alg, use: use, detail: "suite " + suite}) }
	kexSeen := false
	for j, t := range tokens {
		switch strings.ToUpper(t) {
		case "ECDHE", "EECDH", "KECDHE", "ECDH", "KEECDH":
			add("ECDHE", UseKeyExch)
			kexSeen = true
		case "DHE", "EDH", "KEDH", "KDHE", "DH":
			add("DHE", UseKeyExch)
			kexSeen = true
		case "RSA", "ARSA", "KRSA":
			if j == 0 && !kexSeen && len(tokens) == 1 {
				add("RSA-PKCS1v1.5", UseKeyExch) // static RSA key transport
			} else if strings.ToUpper(t) == "KRSA" {
				add("RSA-PKCS1v1.5", UseKeyExch)
			} else {
				add("RSA", UseSignature)
			}
		case "ECDSA", "AECDSA":
			add("ECDSA", UseSignature)
		case "DSS", "ADSS":
			add("DSA", UseSignature)
		}
	}
	return out
}

var symStart = regexp.MustCompile(`^(AES|DES|CBC3|RC4|CAMELLIA|SEED|IDEA|ARIA|CHACHA20)`)

// opensslCipherHits classifies one entry of an OpenSSL cipher string.
func opensslCipherHits(c string) []hit {
	if c == "" || c[0] == '!' || c[0] == '-' {
		return nil
	}
	c = strings.TrimLeft(c, "+@")
	if strings.Contains(c, "@") {
		return nil // OpenSSH-style name (aes256-gcm@openssh.com), not an OpenSSL suite
	}
	if strings.HasPrefix(strings.ToUpper(c), "TLS_") {
		return cipherSuiteHits(c)
	}
	// OpenSSL suite names are upper case; lower-case names (aes128-ctr, chacha20-poly1305)
	// are OpenSSH or other bare ciphers and carry no key exchange.
	if symStart.MatchString(c) && c == strings.ToUpper(c) && !strings.Contains(c, "+") {
		// OpenSSL names without a key-exchange prefix (AES128-GCM-SHA256) are static RSA.
		return []hit{{alg: "RSA-PKCS1v1.5", use: UseKeyExch, detail: "suite " + c + " (static RSA key transport)"}}
	}
	parts := strings.FieldsFunc(c, func(r rune) bool { return r == '-' || r == '+' })
	return kexAuthHits(parts, c)
}

var (
	tlsCipherDirective = regexp.MustCompile(`(?i)^\s*(ssl_ciphers|sslciphersuite|sslproxyciphersuite|ssl-default-(?:bind|server)-ciphers|ssl-default-(?:bind|server)-ciphersuites|ciphers|ciphersuites|cipherstring|cipher_suites|cipher-suites|ssl_cipher_list|tls_ciphers)\b\s*[=:]?\s*(.+)$`)
	tlsGroupDirective  = regexp.MustCompile(`(?i)^\s*(ssl_ecdh_curve|ssl-default-(?:bind|server)-curves|curves|groups|ecdhcurve|ecdh_curve|ecdh-curve|ssl_conf_command\s+(?:groups|curves)|sslopensslconfcmd\s+(?:groups|curves)|tls_groups)\b\s*[=:]?\s*(.+)$`)
	tlsProtoDirective  = regexp.MustCompile(`(?i)^\s*(ssl_protocols|sslprotocol|minprotocol|ssl-min-ver|min_version|minversion|tls_min_version|ssl-default-bind-options)\b\s*[=:]?\s*(.+)$`)
	tlsVersionToken    = regexp.MustCompile(`(?i)(?:^|[\s:+=,"'])(?:TLSv?|tls)\s*(1(?:\.[0-3])?|1_[0-3])\b`)
)

func isTLSConfigCandidate(base, ext string) bool {
	switch ext {
	case ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".xml", ".json":
		return true
	case "":
		return base != "" && base[0] != '.' && !isManifest(base)
	}
	return false
}

func scanTLSConfig(tf *textFile) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t[0] == ';' || strings.HasPrefix(t, "//") {
			continue
		}
		emit := func(rule string, hs []hit) {
			for _, h := range hs {
				f := newFinding(tf.rel, i+1, "tls-config", "", rule, h, redact(line))
				f.Suite = strings.TrimPrefix(h.detail, "suite ")
				out = append(out, f)
			}
		}
		if m := tlsCipherDirective.FindStringSubmatch(line); m != nil {
			var hs []hit
			for _, c := range splitList(m[2]) {
				hs = append(hs, opensslCipherHits(c)...)
			}
			emit("tls.ciphers", collapse(hs))
			continue
		}
		if m := tlsGroupDirective.FindStringSubmatch(line); m != nil {
			emit("tls.groups", groupHits(m[2]))
			continue
		}
		if m := tlsProtoDirective.FindStringSubmatch(line); m != nil {
			var hs []hit
			for _, v := range tlsVersionToken.FindAllStringSubmatch(m[2], -1) {
				ver := strings.ReplaceAll(v[1], "_", ".")
				if ver == "1" {
					ver = "1.0"
				}
				if ver == "1.3" {
					continue // TLS 1.3 is classified through its groups
				}
				hs = append(hs, hit{alg: "TLS " + ver, use: UseProtocol, detail: "no post-quantum key exchange before TLS 1.3"})
			}
			emit("tls.protocols", collapse(hs))
		}
	}
	return out
}

// collapse keeps one hit per (algorithm, use), joining the suites that produced it.
func collapse(hs []hit) []hit {
	idx := map[string]int{}
	var out []hit
	for _, h := range hs {
		k := h.alg + "\x00" + h.use
		if j, ok := idx[k]; ok {
			s := strings.TrimPrefix(h.detail, "suite ")
			if s != "" && !strings.Contains(out[j].detail, s) {
				out[j].detail += ", " + s
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, h)
	}
	return out
}

// ---------- SSH ----------

func isSSHConfig(path, base string) bool {
	if base == "sshd_config" || base == "ssh_config" || strings.HasSuffix(base, ".sshd_config") || strings.HasSuffix(base, ".ssh_config") {
		return true
	}
	dir := filepath.Base(filepath.Dir(path))
	if dir == ".ssh" && base == "config" {
		return true
	}
	return (dir == "sshd_config.d" || dir == "ssh_config.d") && strings.HasSuffix(base, ".conf")
}

// sshAlg classifies an OpenSSH algorithm name.
func sshAlg(name string) (hit, bool) {
	n := strings.ToLower(strings.TrimLeft(name, "+-^"))
	n = strings.TrimSuffix(n, "-cert-v01@openssh.com")
	switch {
	case strings.HasPrefix(n, "mlkem768x25519"):
		return hit{alg: "MLKEM768-X25519", use: UseKeyExch}, true
	case strings.HasPrefix(n, "mlkem768nistp256"):
		return hit{alg: "MLKEM768-P256", use: UseKeyExch}, true
	case strings.HasPrefix(n, "mlkem1024nistp384"):
		return hit{alg: "MLKEM1024-P384", use: UseKeyExch}, true
	case strings.HasPrefix(n, "sntrup761x25519"):
		return hit{alg: "sntrup761x25519", use: UseKeyExch}, true
	case strings.HasPrefix(n, "curve25519-sha256"):
		return hit{alg: "X25519", use: UseKeyExch}, true
	case strings.HasPrefix(n, "curve448"):
		return hit{alg: "X448", use: UseKeyExch}, true
	case strings.HasPrefix(n, "ecdh-sha2-nistp"):
		return hit{alg: withCurve("ECDH", "p"+strings.TrimPrefix(n, "ecdh-sha2-nistp")), use: UseKeyExch}, true
	case strings.HasPrefix(n, "diffie-hellman-"):
		return hit{alg: "DH", use: UseKeyExch}, true
	case n == "ssh-rsa" || strings.HasPrefix(n, "rsa-sha2-"):
		return hit{alg: "RSA", use: UseSignature}, true
	case strings.HasPrefix(n, "ecdsa-sha2-nistp") || strings.HasPrefix(n, "sk-ecdsa-sha2-nistp"):
		c := n[strings.Index(n, "nistp")+5:]
		if j := strings.IndexByte(c, '@'); j >= 0 {
			c = c[:j]
		}
		return hit{alg: withCurve("ECDSA", "p"+c), use: UseSignature}, true
	case n == "ssh-ed25519" || strings.HasPrefix(n, "sk-ssh-ed25519"):
		return hit{alg: "Ed25519", use: UseSignature}, true
	case n == "ssh-ed448":
		return hit{alg: "Ed448", use: UseSignature}, true
	case n == "ssh-dss":
		return hit{alg: "DSA", use: UseSignature}, true
	}
	return hit{}, false
}

var (
	sshAlgDirective = regexp.MustCompile(`(?i)^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms|HostbasedAcceptedKeyTypes|CASignatureAlgorithms)\s*[= ]\s*(.+)$`)
	sshHostKey      = regexp.MustCompile(`(?i)^\s*HostKey\s*[= ]\s*(\S+)`)
)

func scanSSHConfig(tf *textFile) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if m := sshAlgDirective.FindStringSubmatch(line); m != nil {
			for _, a := range strings.Split(strings.TrimSpace(m[2]), ",") {
				a = strings.TrimSpace(a)
				if a == "" || a[0] == '-' { // "-alg" removes an algorithm
					continue
				}
				if h, ok := sshAlg(a); ok {
					h.detail = m[1] + " " + a
					f := newFinding(tf.rel, i+1, "ssh-config", "", "ssh."+strings.ToLower(m[1]), h, redact(line))
					f.Suite = strings.TrimLeft(a, "+^")
					out = append(out, f)
				}
			}
			continue
		}
		if m := sshHostKey.FindStringSubmatch(line); m != nil {
			b := strings.ToLower(filepath.Base(m[1]))
			var h hit
			switch {
			case strings.Contains(b, "rsa"):
				h = hit{alg: "RSA", use: UsePrivateKey}
			case strings.Contains(b, "ecdsa"):
				h = hit{alg: "ECDSA", use: UsePrivateKey}
			case strings.Contains(b, "ed25519"):
				h = hit{alg: "Ed25519", use: UsePrivateKey}
			case strings.Contains(b, "dsa"):
				h = hit{alg: "DSA", use: UsePrivateKey}
			default:
				continue
			}
			h.detail = "SSH host key " + m[1]
			out = append(out, newFinding(tf.rel, i+1, "ssh-config", "", "ssh.hostkey", h, redact(line)))
		}
	}
	return out
}

// ---------- JWS/JWE algorithm names in configuration ----------

var (
	algKeyLine  = regexp.MustCompile(`(?i)alg`)
	algConfigRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(` + jwsAlgNames + `)(?:[^A-Za-z0-9_+-]|$)`)
)

// scanAlgConfig finds JWS/JWE algorithm names on configuration lines that name an algorithm
// ("algorithm": "RS256", jwt_alg = ES256, algorithms: [RS256]).
func scanAlgConfig(tf *textFile) []Finding {
	var out []Finding
	for i, line := range tf.lines {
		if len(line) > 4096 || !algKeyLine.MatchString(line) {
			continue
		}
		for _, m := range algConfigRe.FindAllStringSubmatch(line, -1) {
			out = append(out, newFinding(tf.rel, i+1, "jwt", "", "config.jws", jwsHit(m[1]), redact(line)))
		}
	}
	return out
}
