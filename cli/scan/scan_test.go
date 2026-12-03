package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// write creates files under dir; keys are slash paths.
func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func scanDir(t *testing.T, dir string) *Report {
	t.Helper()
	rep, err := Scan([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// want asserts a finding with this file, line (0 = any), algorithm, use and classification.
func want(t *testing.T, rep *Report, file string, line int, alg, use string, vuln bool) Finding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.File == file && (line == 0 || f.Line == line) && f.Algorithm == alg && (use == "" || f.Use == use) {
			if f.QuantumVulnerable != vuln {
				t.Errorf("%s:%d %s: quantumVulnerable=%v, want %v", file, f.Line, alg, f.QuantumVulnerable, vuln)
			}
			return f
		}
	}
	var got []string
	for _, f := range rep.Findings {
		if f.File == file {
			got = append(got, fmt.Sprintf("%d %s %s", f.Line, f.Algorithm, f.Use))
		}
	}
	t.Errorf("no finding %s:%d %s %s; have %v", file, line, alg, use, got)
	return Finding{}
}

func none(t *testing.T, rep *Report, file string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.File == file {
			t.Errorf("unexpected finding in %s: %+v", file, f)
		}
	}
}

func TestNodeSource(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"app/crypto.js": strings.Join([]string{
		`const crypto = require('node:crypto');`, // 1
		`const kp = crypto.generateKeyPairSync('rsa', {`,
		`  modulusLength: 3072,`,
		`});`,
		`const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });`, // 5
		`const dh = crypto.createECDH('prime256v1');`,
		`const w = crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, b);`,
		`const o = crypto.privateDecrypt(key, b);`,
		`const s = crypto.createSign('SHA256');`,
		`const jwt = sign(claims, key, { algorithm: "ES256" });`, // 10
		`const pq = crypto.generateKeyPairSync('ml-kem-768');`,
		`// crypto.createECDH('secp256k1') in a comment is ignored`,
		`const h = crypto.createHash('md5');`,
		`const k = await subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048 }, true, ['sign']);`,
		"const g = crypto.createDiffieHellman(2048);", // 15
		"const srv = tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' });",
	}, "\n")})
	rep := scanDir(t, dir)
	f := want(t, rep, "app/crypto.js", 2, "RSA", UseKeyGen, true)
	if f.Param != "3072" || f.Language != "node" || f.Kind != "source" {
		t.Errorf("rsa keygen: %+v", f)
	}
	want(t, rep, "app/crypto.js", 5, "EC-P384", UseKeyGen, true)
	want(t, rep, "app/crypto.js", 6, "ECDH-P256", UseKeyExch, true)
	want(t, rep, "app/crypto.js", 7, "RSA-PKCS1v1.5", UseEncryption, true)
	want(t, rep, "app/crypto.js", 8, "RSA-OAEP", UseEncryption, true)
	want(t, rep, "app/crypto.js", 9, "RSA/ECDSA", UseSignature, true)
	want(t, rep, "app/crypto.js", 10, "ES256", UseSignature, true)
	want(t, rep, "app/crypto.js", 11, "ML-KEM-768", UseKeyGen, false)
	want(t, rep, "app/crypto.js", 13, "MD5", UseHash, false)
	want(t, rep, "app/crypto.js", 14, "RSASSA-PSS", UseSignature, true)
	want(t, rep, "app/crypto.js", 15, "DH", UseKeyExch, true)
	want(t, rep, "app/crypto.js", 16, "X25519MLKEM768", UseKeyExch, false)
	want(t, rep, "app/crypto.js", 16, "X25519", UseKeyExch, true)
	for _, f := range rep.Findings {
		if f.Line == 12 {
			t.Errorf("comment line scanned: %+v", f)
		}
	}
}

func TestPythonSource(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"svc/keys.py": strings.Join([]string{
		`from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, mlkem`,
		`key = rsa.generate_private_key(public_exponent=65537, key_size=4096)`,
		`ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))`,
		`sig = key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())`,
		`eck = ec.generate_private_key(ec.SECP256R1())`, // 5
		`shared = eck.exchange(ec.ECDH(), peer)`,
		`token = jwt.encode(claims, key, algorithm="RS256")`,
		`kem = mlkem.MLKEM768PrivateKey.generate()`,
		`# rsa.generate_private_key(65537, 1024) is only a comment`,
		`d = hashlib.sha1(b"x").hexdigest()`, // 10
		`s2 = key.sign(data, padding.PKCS1v15(), hashes.SHA256())`,
	}, "\n")})
	rep := scanDir(t, dir)
	f := want(t, rep, "svc/keys.py", 2, "RSA", UseKeyGen, true)
	if f.Param != "4096" || f.Language != "python" {
		t.Errorf("py rsa: %+v", f)
	}
	want(t, rep, "svc/keys.py", 3, "RSA-OAEP", UseEncryption, true)
	want(t, rep, "svc/keys.py", 4, "RSASSA-PSS", UseSignature, true)
	want(t, rep, "svc/keys.py", 5, "EC-P256", UseKeyGen, true)
	want(t, rep, "svc/keys.py", 6, "ECDH", UseKeyExch, true)
	want(t, rep, "svc/keys.py", 7, "RS256", UseSignature, true)
	want(t, rep, "svc/keys.py", 8, "ML-KEM-768", UseKeyExch, false)
	want(t, rep, "svc/keys.py", 10, "SHA-1", UseHash, false)
	want(t, rep, "svc/keys.py", 11, "RSASSA-PKCS1-v1_5", UseSignature, true)
	for _, f := range rep.Findings {
		if f.Line == 9 {
			t.Errorf("comment line scanned: %+v", f)
		}
	}
}

func TestGoSource(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"cmd/main.go": strings.Join([]string{
		`package main`,
		`func f() {`,
		`	k, _ := rsa.GenerateKey(rand.Reader, 2048)`,
		`	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, msg, nil)`,
		`	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`, // 5
		`	x, _ := ecdh.X25519().GenerateKey(rand.Reader)`,
		`	dk, _ := mlkem.GenerateKey768()`,
		`	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)`,
		`	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}`,
		`	cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}`, // 10
		`	c := elliptic.P384()`,
		`	_, _ = ed25519.GenerateKey(nil)`,
		`}`,
	}, "\n")})
	rep := scanDir(t, dir)
	f := want(t, rep, "cmd/main.go", 3, "RSA", UseKeyGen, true)
	if f.Param != "2048" || f.Language != "go" {
		t.Errorf("go rsa: %+v", f)
	}
	want(t, rep, "cmd/main.go", 4, "RSA-OAEP", UseEncryption, true)
	want(t, rep, "cmd/main.go", 5, "ECDSA-P256", UseKeyGen, true)
	want(t, rep, "cmd/main.go", 6, "X25519", UseKeyExch, true)
	want(t, rep, "cmd/main.go", 7, "ML-KEM-768", UseKeyExch, false)
	want(t, rep, "cmd/main.go", 8, "RS256", UseSignature, true)
	want(t, rep, "cmd/main.go", 9, "X25519MLKEM768", UseKeyExch, false)
	want(t, rep, "cmd/main.go", 9, "ECDH-P256", UseKeyExch, true)
	want(t, rep, "cmd/main.go", 10, "ECDHE", UseKeyExch, true)
	want(t, rep, "cmd/main.go", 10, "RSA", UseSignature, true)
	want(t, rep, "cmd/main.go", 11, "EC-P384", UseKeyGen, true)
	want(t, rep, "cmd/main.go", 12, "Ed25519", UseSignature, true)
	// the fallback rule does not double-report a curve already covered by ecdsa.GenerateKey
	for _, f := range rep.Findings {
		if f.Line == 5 && f.Algorithm == "EC-P256" {
			t.Errorf("fallback fired on a matched line: %+v", f)
		}
	}
}

func TestManifests(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"package.json":     `{"name":"x","dependencies":{"jsonwebtoken":"^9.0.2","left-pad":"1.0.0","@noble/curves":"1.4.0"},"devDependencies":{"bcrypt":"5.1.1"}}`,
		"requirements.txt": "# deps\nPyJWT[crypto]==2.8.0\nrequests>=2\nparamiko\n-r other.txt\n",
		"pyproject.toml":   "[project]\ndependencies = [\n  \"python-jose>=3.3\",\n  \"httpx\",\n]\n[tool.poetry.dependencies]\necdsa = \"0.19.0\"\n",
		"go.mod":           "module x\n\ngo 1.27\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgithub.com/cloudflare/circl v1.6.0\n\tgolang.org/x/text v0.20.0\n)\n",
	})
	rep := scanDir(t, dir)
	lib := func(file, name, ver string, vuln bool) {
		t.Helper()
		for _, f := range rep.Findings {
			if f.File == file && f.Library != nil && f.Library.Name == name {
				if f.Library.Version != ver || f.QuantumVulnerable != vuln || f.Use != UseDependency || f.Kind != "manifest" {
					t.Errorf("%s %s: %+v %+v", file, name, f, f.Library)
				}
				return
			}
		}
		t.Errorf("no dependency %s in %s", name, file)
	}
	lib("package.json", "jsonwebtoken", "^9.0.2", true)
	lib("package.json", "@noble/curves", "1.4.0", true)
	lib("package.json", "bcrypt", "5.1.1", false)
	lib("requirements.txt", "pyjwt", "2.8.0", true)
	lib("requirements.txt", "paramiko", "", true)
	lib("pyproject.toml", "python-jose", "", true)
	lib("pyproject.toml", "ecdsa", "0.19.0", true)
	lib("go.mod", "github.com/golang-jwt/jwt/v5", "v5.2.1", true)
	lib("go.mod", "github.com/cloudflare/circl", "v1.6.0", false)
	for _, f := range rep.Findings {
		if f.Library != nil && (f.Library.Name == "left-pad" || f.Library.Name == "requests" || f.Library.Name == "httpx" || f.Library.Name == "golang.org/x/text") {
			t.Errorf("non-crypto dependency reported: %+v", f.Library)
		}
	}
}

func rsaJWK(t *testing.T, bits int) map[string]string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": "AQAB"}
}

func TestJWKSAndJWT(t *testing.T) {
	dir := t.TempDir()
	set, _ := json.MarshalIndent(map[string]any{"keys": []any{
		rsaJWK(t, 2048),
		map[string]string{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "use": "sig"},
		map[string]string{"kty": "OKP", "crv": "X25519", "x": "AA"},
		map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": "AA"},
		map[string]string{"kty": "oct", "k": "c2VjcmV0", "alg": "HS256"},
	}}, "", "  ")
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES384","typ":"JWT"}`))
	body := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","iat":1}`))
	token := hdr + "." + body + ".c2lnbmF0dXJlLWJ5dGVz"
	write(t, dir, map[string]string{
		"public/jwks.json":  string(set),
		"fixtures/req.http": "GET /me\nAuthorization: Bearer " + token + "\n",
		"settings.yaml":     "jwt:\n  algorithm: PS512\n  issuer: me\nother: RS256\n",
	})
	rep := scanDir(t, dir)
	f := want(t, rep, "public/jwks.json", 0, "RS256", UsePublicKey, true)
	if f.Param != "2048" || f.Kind != "jwks" || f.Line == 0 {
		t.Errorf("rsa jwk: %+v", f)
	}
	want(t, rep, "public/jwks.json", 0, "ECDSA-P256", UsePublicKey, true)
	want(t, rep, "public/jwks.json", 0, "X25519", UsePublicKey, true)
	want(t, rep, "public/jwks.json", 0, "ML-DSA-65", UsePublicKey, false)
	want(t, rep, "public/jwks.json", 0, "HS256", UsePrivateKey, false)
	j := want(t, rep, "fixtures/req.http", 2, "ES384", UseSignature, true)
	if j.Kind != "jwt" || strings.Contains(j.Evidence+j.Detail, "eyJ") {
		t.Errorf("jwt finding leaks or wrong kind: %+v", j)
	}
	want(t, rep, "settings.yaml", 2, "PS512", UseSignature, true)
	for _, f := range rep.Findings {
		if f.File == "settings.yaml" && f.Line == 4 {
			t.Errorf("alg name on a non-alg line reported: %+v", f)
		}
	}
	out, _ := json.Marshal(rep)
	if bytes.Contains(out, []byte(token)) || bytes.Contains(out, []byte(hdr)) {
		t.Error("report contains the JWT")
	}
}

func TestTLSConfigs(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;\n  ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:!aNULL';\n  ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n}\n",
		"apache/ssl.conf": "SSLProtocol -all +TLSv1.3\nSSLCipherSuite TLS_RSA_WITH_AES_128_CBC_SHA\nSSLOpenSSLConfCmd Groups SecP256r1MLKEM768:ffdhe2048\n",
		"openssl.cnf":     "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = mlkem768:x25519\n",
	})
	rep := scanDir(t, dir)
	want(t, rep, "nginx/site.conf", 2, "TLS 1.1", UseProtocol, true)
	want(t, rep, "nginx/site.conf", 2, "TLS 1.2", UseProtocol, true)
	f := want(t, rep, "nginx/site.conf", 3, "ECDHE", UseKeyExch, true)
	if f.Kind != "tls-config" || !strings.Contains(f.Suite, "ECDHE-ECDSA-AES256-GCM-SHA384") {
		t.Errorf("ecdhe: %+v", f)
	}
	want(t, rep, "nginx/site.conf", 3, "ECDSA", UseSignature, true)
	want(t, rep, "nginx/site.conf", 3, "DHE", UseKeyExch, true)
	want(t, rep, "nginx/site.conf", 3, "RSA", UseSignature, true)
	want(t, rep, "nginx/site.conf", 4, "X25519MLKEM768", UseKeyExch, false)
	want(t, rep, "nginx/site.conf", 4, "X25519", UseKeyExch, true)
	want(t, rep, "nginx/site.conf", 4, "ECDH-P384", UseKeyExch, true)
	want(t, rep, "apache/ssl.conf", 2, "RSA-PKCS1v1.5", UseKeyExch, true)
	want(t, rep, "apache/ssl.conf", 3, "SecP256r1MLKEM768", UseKeyExch, false)
	want(t, rep, "apache/ssl.conf", 3, "DH", UseKeyExch, true)
	for _, f := range rep.Findings {
		if f.File == "apache/ssl.conf" && f.Line == 1 {
			t.Errorf("TLS 1.3-only protocol line reported: %+v", f)
		}
	}
	want(t, rep, "openssl.cnf", 2, "TLS 1.2", UseProtocol, true)
	want(t, rep, "openssl.cnf", 3, "ML-KEM-768", UseKeyExch, false)
	want(t, rep, "openssl.cnf", 3, "X25519", UseKeyExch, true)
}

func sshBlob(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func TestSSH(t *testing.T) {
	dir := t.TempDir()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlob := sshBlob([]byte("ssh-rsa"), big.NewInt(int64(k.E)).Bytes(), append([]byte{0}, k.N.Bytes()...))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	edBlob := sshBlob([]byte("ssh-ed25519"), pub)
	// openssh-key-v1 with an unencrypted ed25519 public key; the private section is filler.
	priv := append([]byte("openssh-key-v1\x00"), sshBlob([]byte("none"), []byte("none"), nil)...)
	priv = binary.BigEndian.AppendUint32(priv, 1)
	priv = append(priv, sshBlob(edBlob, []byte("private-section-not-parsed"))...)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: priv})
	write(t, dir, map[string]string{
		"etc/ssh/sshd_config":                   "# comment KexAlgorithms ssh-rsa\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,-diffie-hellman-group1-sha1\nHostKeyAlgorithms +ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com\nHostKey /etc/ssh/ssh_host_ecdsa_key\n",
		"home/.ssh/config":                      "Host *\n  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n  Ciphers aes128-ctr,chacha20-poly1305@openssh.com\n",
		"etc/ssh/sshd_config.d/10-ciphers.conf": "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr\n",
		"etc/stunnel/bare":                      "ciphers = aes256-gcm@openssh.com:aes128-ctr\n",
		"home/.ssh/authorized_keys":             "ssh-rsa " + base64.StdEncoding.EncodeToString(rsaBlob) + " alice@host\nssh-ed25519 " + base64.StdEncoding.EncodeToString(edBlob) + " bob\n",
		"home/.ssh/id_ed25519":                  string(privPEM),
	})
	rep := scanDir(t, dir)
	want(t, rep, "etc/ssh/sshd_config", 2, "MLKEM768-X25519", UseKeyExch, false)
	want(t, rep, "etc/ssh/sshd_config", 2, "sntrup761x25519", UseKeyExch, false)
	want(t, rep, "etc/ssh/sshd_config", 2, "X25519", UseKeyExch, true)
	want(t, rep, "etc/ssh/sshd_config", 3, "Ed25519", UseSignature, true)
	want(t, rep, "etc/ssh/sshd_config", 3, "RSA", UseSignature, true)
	want(t, rep, "etc/ssh/sshd_config", 4, "ECDSA", UsePrivateKey, true)
	for _, f := range rep.Findings {
		if f.File == "etc/ssh/sshd_config" && (f.Line == 1 || f.Algorithm == "DH") {
			t.Errorf("comment or removed algorithm reported: %+v", f)
		}
	}
	want(t, rep, "home/.ssh/config", 2, "ECDSA-P384", UseSignature, true)
	// SSH Ciphers lines are symmetric only: never static RSA, never a TLS finding, never vulnerable.
	for _, f := range rep.Findings {
		ssh := f.File == "home/.ssh/config" || strings.HasPrefix(f.File, "etc/ssh/") || f.File == "etc/stunnel/bare"
		if ssh && (f.Kind == "tls-config" || f.Algorithm == "RSA-PKCS1v1.5" || (f.Line == 3 && f.File == "home/.ssh/config" && f.QuantumVulnerable)) {
			t.Errorf("SSH cipher misclassified: %+v", f)
		}
		if (f.File == "etc/ssh/sshd_config.d/10-ciphers.conf" || f.File == "etc/stunnel/bare") && f.QuantumVulnerable {
			t.Errorf("PQ-safe cipher list reported vulnerable: %+v", f)
		}
	}
	f := want(t, rep, "home/.ssh/authorized_keys", 1, "RSA", UsePublicKey, true)
	if f.Param != "2048" || f.Kind != "ssh-key" {
		t.Errorf("ssh rsa key: %+v", f)
	}
	want(t, rep, "home/.ssh/authorized_keys", 2, "Ed25519", UsePublicKey, true)
	want(t, rep, "home/.ssh/id_ed25519", 1, "Ed25519", UsePrivateKey, true)
}

func selfSigned(t *testing.T, pub, priv any, cn string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCertificatesAndKeys(t *testing.T) {
	dir := t.TempDir()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaCert := selfSigned(t, &rk.PublicKey, rk, "rsa.example.test")
	ecCert := selfSigned(t, &ek.PublicKey, ek, "ec.example.test")
	p8, _ := x509.MarshalPKCS8PrivateKey(ek)
	spki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	bundle := "intro text\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rsaCert})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecCert}))
	write(t, dir, map[string]string{
		"tls/chain.crt":  bundle,
		"tls/server.key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})),
		"tls/legacy.key": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})),
		"tls/pub.pem":    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
	})
	if err := os.WriteFile(filepath.Join(dir, "tls/ca.der"), rsaCert, 0o644); err != nil {
		t.Fatal(err)
	}
	rep := scanDir(t, dir)
	c := want(t, rep, "tls/chain.crt", 2, "RSA", UseCert, true)
	if c.Param != "2048" || c.Cert == nil || c.Cert.Subject != "CN=rsa.example.test" || c.Cert.SigAlgorithm != "RSASSA-PKCS1-v1_5" ||
		c.Cert.NotAfter != "2027-01-01T00:00:00Z" || c.Cert.Serial != "1092" || len(c.Cert.SHA256) != 64 || c.Cert.Format != "PEM" {
		t.Errorf("rsa cert: %+v %+v", c, c.Cert)
	}
	e := want(t, rep, "tls/chain.crt", 0, "ECDSA-P384", UseCert, true)
	if e.Cert == nil || e.Cert.SigAlgorithm != "ECDSA" || e.Line <= 2 {
		t.Errorf("ec cert: %+v", e)
	}
	d := want(t, rep, "tls/ca.der", 0, "RSA", UseCert, true)
	if d.Cert == nil || d.Cert.Format != "DER" {
		t.Errorf("der cert: %+v", d)
	}
	want(t, rep, "tls/server.key", 1, "ECDSA-P384", UsePrivateKey, true)
	want(t, rep, "tls/legacy.key", 1, "RSA", UsePrivateKey, true)
	want(t, rep, "tls/pub.pem", 1, "RSA", UsePublicKey, true)
	out, _ := json.Marshal(rep)
	b64 := base64.StdEncoding.EncodeToString(p8)
	if bytes.Contains(out, []byte(b64[:40])) {
		t.Error("report contains private key material")
	}
}

func TestWalkRules(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"node_modules/lib/index.js": "crypto.createECDH('prime256v1')",
		"vendor/x.go":               "rsa.GenerateKey(rand.Reader, 1024)",
		"skipme/a.js":               "crypto.createECDH('prime256v1')",
		"ok/a.js":                   "crypto.createECDH('prime256v1')",
		"big.js":                    strings.Repeat("// pad\n", 700000) + "crypto.createECDH('prime256v1')\n",
		"bin.dat":                   "\x00\x01crypto.createECDH('prime256v1')",
	})
	outside := t.TempDir()
	write(t, outside, map[string]string{"secret.js": "crypto.createECDH('prime256v1')"})
	if err := os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(dir, "link.js")); err != nil {
		t.Skip("symlinks not supported:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	rep, err := Scan([]string{dir}, Options{Exclude: []string{"skipme"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].File != "ok/a.js" {
		t.Errorf("findings %+v", rep.Findings)
	}
	// a single file as the root
	rep, err = Scan([]string{filepath.Join(dir, "ok/a.js")}, Options{})
	if err != nil || len(rep.Findings) != 1 || rep.Findings[0].File != "a.js" {
		t.Errorf("file root: %v %+v", err, rep)
	}
	if _, err := Scan([]string{filepath.Join(dir, "missing")}, Options{}); err == nil {
		t.Error("missing root: no error")
	}
}

func TestRedact(t *testing.T) {
	line := `const key = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"; const t = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.sig"; crypto.createECDH('prime256v1')`
	r := redact(line)
	if strings.Contains(r, "MIIEvQ") || strings.Contains(r, "eyJhbGci") || !strings.Contains(r, "createECDH") {
		t.Errorf("redact: %q", r)
	}
	if len([]rune(redact(strings.Repeat("a b ", 100)))) > 160 {
		t.Error("not truncated")
	}
}

func TestCommandLine(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"a.js": "crypto.createECDH('prime256v1')\ncrypto.createHash('sha256')\n"})
	var out, errb bytes.Buffer
	if code := Main([]string{dir, "--format", "json"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Format != ReportFormat || rep.Summary.Findings != 2 || rep.Summary.QuantumVulnerable != 1 {
		t.Errorf("json report: %v %+v", err, rep)
	}
	out.Reset()
	if code := Main([]string{"--fail-on-vulnerable", dir}, &out, &errb); code != 3 {
		t.Errorf("--fail-on-vulnerable: exit %d", code)
	}
	if !strings.Contains(out.String(), "YES  ECDH-P256") || !strings.Contains(out.String(), "2 findings, 1 quantum-vulnerable") {
		t.Errorf("text output: %s", out.String())
	}
	if code := Main([]string{"--format", "xml", dir}, &out, &errb); code != 2 {
		t.Errorf("bad format: exit %d", code)
	}
	if code := Main([]string{"--nope"}, &out, &errb); code != 2 {
		t.Errorf("bad flag: exit %d", code)
	}
	if code := Main([]string{filepath.Join(dir, "missing")}, &out, &errb); code != 1 {
		t.Errorf("missing path: exit %d", code)
	}
	o := filepath.Join(t.TempDir(), "r.json")
	if code := Main([]string{"--format", "json", "-o", o, dir}, &out, &errb); code != 0 {
		t.Errorf("-o: exit %d", code)
	}
	if b, err := os.ReadFile(o); err != nil || !bytes.Contains(b, []byte(`"pqs-scan/v1"`)) {
		t.Errorf("-o file: %v", err)
	}
}

func TestCatalog(t *testing.T) {
	for _, n := range []string{"RSA", "RSA-OAEP", "RS256", "ECDH-P256", "X25519", "Ed25519", "DH", "DSA", "ECDHE", "TLS 1.2"} {
		if !Vulnerable(n) {
			t.Errorf("%s should be quantum-vulnerable", n)
		}
	}
	for _, n := range []string{"ML-KEM-768", "ML-DSA-65", "X25519MLKEM768", "X-Wing", "AES-256-GCM", "SHA-256", "HMAC-SHA-256", "HS256", "sntrup761x25519"} {
		if Vulnerable(n) {
			t.Errorf("%s should not be quantum-vulnerable", n)
		}
		if _, ok := Lookup(n); !ok {
			t.Errorf("%s missing from the catalog", n)
		}
	}
	if in, _ := Lookup("AES-128-GCM"); in.Mode != "gcm" || in.Primitive != "ae" || in.NISTQ != 1 {
		t.Errorf("aes-128-gcm: %+v", in)
	}
}
