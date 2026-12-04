package scan

import (
	"regexp"
	"strconv"
	"strings"
)

// Info describes a canonical algorithm name used in findings. The field values follow the
// CycloneDX 1.7 cryptoProperties enums (bom-1.7.schema.json and cryptography-defs.schema.json) so
// pql cbom can copy them as they are.
type Info struct {
	Family     string   // algorithmFamiliesEnum value, "" when the enum has none
	Primitive  string   // algorithmProperties.primitive
	Curve      string   // ellipticCurvesEnum value
	Padding    string   // algorithmProperties.padding
	Mode       string   // algorithmProperties.mode
	Param      string   // parameterSetIdentifier (key or output size in bits)
	Functions  []string // algorithmProperties.cryptoFunctions
	OID        string
	Classical  int  // classicalSecurityLevel in bits, 0 when unknown
	NISTQ      int  // nistQuantumSecurityLevel (0 = broken by a quantum computer)
	Vulnerable bool // broken by Shor's algorithm (RSA, finite-field DH, elliptic curves)
	Protocol   string
}

var (
	sig  = []string{"sign", "verify"}
	enc  = []string{"encrypt", "decrypt"}
	kex  = []string{"keyderive"}
	kem  = []string{"keygen", "encapsulate", "decapsulate"}
	hash = []string{"digest"}
	tag  = []string{"tag"}
	gen  = []string{"keygen"}
)

var catalog = map[string]Info{
	// RSA
	"RSA":               {Primitive: "pke", OID: "1.2.840.113549.1.1.1", Classical: 112, Vulnerable: true},
	"RSA-OAEP":          {Family: "RSAES-OAEP", Primitive: "pke", Padding: "oaep", Functions: enc, OID: "1.2.840.113549.1.1.7", Classical: 112, Vulnerable: true},
	"RSA-PKCS1v1.5":     {Family: "RSAES-PKCS1", Primitive: "pke", Padding: "pkcs1v15", Functions: enc, OID: "1.2.840.113549.1.1.1", Classical: 112, Vulnerable: true},
	"RSASSA-PKCS1-v1_5": {Family: "RSASSA-PKCS1", Primitive: "signature", Padding: "pkcs1v15", Functions: sig, OID: "1.2.840.113549.1.1.1", Classical: 112, Vulnerable: true},
	"RSASSA-PSS":        {Family: "RSASSA-PSS", Primitive: "signature", Functions: sig, OID: "1.2.840.113549.1.1.10", Classical: 112, Vulnerable: true},
	"RSA/ECDSA":         {Primitive: "signature", Functions: sig, Vulnerable: true},
	// JWS / JWE algorithm names (RFC 7518, draft-ietf-cose-dilithium)
	"RS256":        {Family: "RSASSA-PKCS1", Primitive: "signature", Padding: "pkcs1v15", Functions: sig, OID: "1.2.840.113549.1.1.11", Classical: 112, Vulnerable: true},
	"RS384":        {Family: "RSASSA-PKCS1", Primitive: "signature", Padding: "pkcs1v15", Functions: sig, OID: "1.2.840.113549.1.1.12", Classical: 112, Vulnerable: true},
	"RS512":        {Family: "RSASSA-PKCS1", Primitive: "signature", Padding: "pkcs1v15", Functions: sig, OID: "1.2.840.113549.1.1.13", Classical: 112, Vulnerable: true},
	"PS256":        {Family: "RSASSA-PSS", Primitive: "signature", Functions: sig, OID: "1.2.840.113549.1.1.10", Classical: 112, Vulnerable: true},
	"PS384":        {Family: "RSASSA-PSS", Primitive: "signature", Functions: sig, OID: "1.2.840.113549.1.1.10", Classical: 112, Vulnerable: true},
	"PS512":        {Family: "RSASSA-PSS", Primitive: "signature", Functions: sig, OID: "1.2.840.113549.1.1.10", Classical: 112, Vulnerable: true},
	"ES256":        {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-256", Functions: sig, OID: "1.2.840.10045.4.3.2", Classical: 128, Vulnerable: true},
	"ES384":        {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-384", Functions: sig, OID: "1.2.840.10045.4.3.3", Classical: 192, Vulnerable: true},
	"ES512":        {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-521", Functions: sig, OID: "1.2.840.10045.4.3.4", Classical: 256, Vulnerable: true},
	"ES256K":       {Family: "ECDSA", Primitive: "signature", Curve: "secg/secp256k1", Functions: sig, Classical: 128, Vulnerable: true},
	"EdDSA":        {Family: "EdDSA", Primitive: "signature", Functions: sig, Classical: 128, Vulnerable: true},
	"HS256":        {Family: "HMAC", Primitive: "mac", Functions: tag, OID: "1.2.840.113549.2.9", Classical: 256, NISTQ: 5},
	"HS384":        {Family: "HMAC", Primitive: "mac", Functions: tag, OID: "1.2.840.113549.2.10", Classical: 256, NISTQ: 5},
	"HS512":        {Family: "HMAC", Primitive: "mac", Functions: tag, OID: "1.2.840.113549.2.11", Classical: 256, NISTQ: 5},
	"RSA1_5":       {Family: "RSAES-PKCS1", Primitive: "pke", Padding: "pkcs1v15", Functions: enc, Classical: 112, Vulnerable: true},
	"ECDH-ES":      {Family: "ECDH", Primitive: "key-agree", Functions: kex, Classical: 128, Vulnerable: true},
	"RSA-OAEP-256": {Family: "RSAES-OAEP", Primitive: "pke", Padding: "oaep", Functions: enc, OID: "1.2.840.113549.1.1.7", Classical: 112, Vulnerable: true},
	// Elliptic curves and finite-field Diffie-Hellman
	"EC":              {Primitive: "other", OID: "1.2.840.10045.2.1", Functions: gen, Classical: 128, Vulnerable: true},
	"EC-P256":         {Primitive: "other", Curve: "nist/P-256", OID: "1.2.840.10045.2.1", Functions: gen, Classical: 128, Vulnerable: true},
	"EC-P384":         {Primitive: "other", Curve: "nist/P-384", OID: "1.2.840.10045.2.1", Functions: gen, Classical: 192, Vulnerable: true},
	"EC-P521":         {Primitive: "other", Curve: "nist/P-521", OID: "1.2.840.10045.2.1", Functions: gen, Classical: 256, Vulnerable: true},
	"EC-secp256k1":    {Primitive: "other", Curve: "secg/secp256k1", OID: "1.2.840.10045.2.1", Functions: gen, Classical: 128, Vulnerable: true},
	"ECDSA":           {Family: "ECDSA", Primitive: "signature", Functions: sig, OID: "1.2.840.10045.2.1", Classical: 128, Vulnerable: true},
	"ECDSA-P256":      {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-256", Functions: sig, OID: "1.2.840.10045.2.1", Classical: 128, Vulnerable: true},
	"ECDSA-P384":      {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-384", Functions: sig, OID: "1.2.840.10045.2.1", Classical: 192, Vulnerable: true},
	"ECDSA-P521":      {Family: "ECDSA", Primitive: "signature", Curve: "nist/P-521", Functions: sig, OID: "1.2.840.10045.2.1", Classical: 256, Vulnerable: true},
	"ECDSA-secp256k1": {Family: "ECDSA", Primitive: "signature", Curve: "secg/secp256k1", Functions: sig, OID: "1.2.840.10045.2.1", Classical: 128, Vulnerable: true},
	"ECDH":            {Family: "ECDH", Primitive: "key-agree", Functions: kex, Classical: 128, Vulnerable: true},
	"ECDHE":           {Family: "ECDH", Primitive: "key-agree", Functions: kex, Classical: 128, Vulnerable: true},
	"ECDH-P256":       {Family: "ECDH", Primitive: "key-agree", Curve: "nist/P-256", Functions: kex, Classical: 128, Vulnerable: true},
	"ECDH-P384":       {Family: "ECDH", Primitive: "key-agree", Curve: "nist/P-384", Functions: kex, Classical: 192, Vulnerable: true},
	"ECDH-P521":       {Family: "ECDH", Primitive: "key-agree", Curve: "nist/P-521", Functions: kex, Classical: 256, Vulnerable: true},
	"ECDH-secp256k1":  {Family: "ECDH", Primitive: "key-agree", Curve: "secg/secp256k1", Functions: kex, Classical: 128, Vulnerable: true},
	"X25519":          {Family: "ECDH", Primitive: "key-agree", Curve: "other/Curve25519", Functions: kex, OID: "1.3.101.110", Classical: 128, Vulnerable: true},
	"X448":            {Family: "ECDH", Primitive: "key-agree", Curve: "other/Curve448", Functions: kex, OID: "1.3.101.111", Classical: 224, Vulnerable: true},
	"Ed25519":         {Family: "EdDSA", Primitive: "signature", Curve: "other/Ed25519", Functions: sig, OID: "1.3.101.112", Classical: 128, Vulnerable: true},
	"Ed448":           {Family: "EdDSA", Primitive: "signature", Curve: "other/Ed448", Functions: sig, OID: "1.3.101.113", Classical: 224, Vulnerable: true},
	"DH":              {Family: "FFDH", Primitive: "key-agree", Functions: kex, OID: "1.2.840.113549.1.3.1", Classical: 112, Vulnerable: true},
	"DHE":             {Family: "FFDH", Primitive: "key-agree", Functions: kex, Classical: 112, Vulnerable: true},
	"DSA":             {Family: "DSA", Primitive: "signature", Functions: sig, OID: "1.2.840.10040.4.1", Classical: 112, Vulnerable: true},
	// Post-quantum and hybrid (FIPS 203, FIPS 204, FIPS 205, IETF hybrids)
	"ML-KEM-512":         {Family: "ML-KEM", Primitive: "kem", Param: "512", Functions: kem, OID: "2.16.840.1.101.3.4.4.1", Classical: 128, NISTQ: 1},
	"ML-KEM-768":         {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, OID: "2.16.840.1.101.3.4.4.2", Classical: 192, NISTQ: 3},
	"ML-KEM-1024":        {Family: "ML-KEM", Primitive: "kem", Param: "1024", Functions: kem, OID: "2.16.840.1.101.3.4.4.3", Classical: 256, NISTQ: 5},
	"ML-KEM":             {Family: "ML-KEM", Primitive: "kem", Functions: kem, NISTQ: 3},
	"ML-DSA-44":          {Family: "ML-DSA", Primitive: "signature", Param: "44", Functions: sig, OID: "2.16.840.1.101.3.4.3.17", Classical: 128, NISTQ: 2},
	"ML-DSA-65":          {Family: "ML-DSA", Primitive: "signature", Param: "65", Functions: sig, OID: "2.16.840.1.101.3.4.3.18", Classical: 192, NISTQ: 3},
	"ML-DSA-87":          {Family: "ML-DSA", Primitive: "signature", Param: "87", Functions: sig, OID: "2.16.840.1.101.3.4.3.19", Classical: 256, NISTQ: 5},
	"ML-DSA":             {Family: "ML-DSA", Primitive: "signature", Functions: sig, NISTQ: 3},
	"SLH-DSA":            {Family: "SLH-DSA", Primitive: "signature", Functions: sig, NISTQ: 1},
	"X-Wing":             {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, Classical: 128, NISTQ: 3},
	"X25519MLKEM768":     {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, Classical: 128, NISTQ: 3},
	"SecP256r1MLKEM768":  {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, Classical: 128, NISTQ: 3},
	"SecP384r1MLKEM1024": {Family: "ML-KEM", Primitive: "kem", Param: "1024", Functions: kem, Classical: 192, NISTQ: 5},
	"MLKEM768-X25519":    {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, Classical: 128, NISTQ: 3},
	"MLKEM768-P256":      {Family: "ML-KEM", Primitive: "kem", Param: "768", Functions: kem, Classical: 128, NISTQ: 3},
	"MLKEM1024-P384":     {Family: "ML-KEM", Primitive: "kem", Param: "1024", Functions: kem, Classical: 192, NISTQ: 5},
	"sntrup761x25519":    {Primitive: "kem", Functions: kem, Classical: 128},
	// Symmetric primitives and hashes: not broken by Shor; listed so the inventory is complete.
	"ChaCha20-Poly1305": {Family: "ChaCha20", Primitive: "ae", Param: "256", Functions: enc, Classical: 256, NISTQ: 5},
	"3DES":              {Family: "3DES", Primitive: "block-cipher", Param: "168", Functions: enc, Classical: 112},
	"DES":               {Family: "DES", Primitive: "block-cipher", Param: "56", Functions: enc, Classical: 56},
	"RC4":               {Family: "RC4", Primitive: "stream-cipher", Functions: enc},
	"Blowfish":          {Family: "Blowfish", Primitive: "block-cipher", Functions: enc},
	"MD5":               {Family: "MD5", Primitive: "hash", Param: "128", Functions: hash, OID: "1.2.840.113549.2.5"},
	"SHA-1":             {Family: "SHA-1", Primitive: "hash", Param: "160", Functions: hash, OID: "1.3.14.3.2.26"},
	"SHA-224":           {Family: "SHA-2", Primitive: "hash", Param: "224", Functions: hash, OID: "2.16.840.1.101.3.4.2.4", Classical: 112, NISTQ: 1},
	"SHA-256":           {Family: "SHA-2", Primitive: "hash", Param: "256", Functions: hash, OID: "2.16.840.1.101.3.4.2.1", Classical: 128, NISTQ: 2},
	"SHA-384":           {Family: "SHA-2", Primitive: "hash", Param: "384", Functions: hash, OID: "2.16.840.1.101.3.4.2.2", Classical: 192, NISTQ: 4},
	"SHA-512":           {Family: "SHA-2", Primitive: "hash", Param: "512", Functions: hash, OID: "2.16.840.1.101.3.4.2.3", Classical: 256, NISTQ: 5},
	"SHA3-256":          {Family: "SHA-3", Primitive: "hash", Param: "256", Functions: hash, OID: "2.16.840.1.101.3.4.2.8", Classical: 128, NISTQ: 2},
	"SHA3-384":          {Family: "SHA-3", Primitive: "hash", Param: "384", Functions: hash, OID: "2.16.840.1.101.3.4.2.9", Classical: 192, NISTQ: 4},
	"SHA3-512":          {Family: "SHA-3", Primitive: "hash", Param: "512", Functions: hash, OID: "2.16.840.1.101.3.4.2.10", Classical: 256, NISTQ: 5},
	// Protocol versions without any post-quantum key exchange.
	"TLS 1.0": {Primitive: "other", Protocol: "tls", Vulnerable: true},
	"TLS 1.1": {Primitive: "other", Protocol: "tls", Vulnerable: true},
	"TLS 1.2": {Primitive: "other", Protocol: "tls", Vulnerable: true},
}

var (
	aesRe  = regexp.MustCompile(`^AES-(128|192|256)(?:-([A-Z0-9]+))?$`)
	hmacRe = regexp.MustCompile(`^HMAC-(.+)$`)
)

// Lookup returns the catalog entry for a canonical algorithm name.
func Lookup(name string) (Info, bool) {
	if in, ok := catalog[name]; ok {
		return in, true
	}
	if m := aesRe.FindStringSubmatch(name); m != nil {
		bits, _ := strconv.Atoi(m[1])
		in := Info{Family: "AES", Primitive: "block-cipher", Param: m[1], Functions: enc, Classical: bits}
		in.NISTQ = map[int]int{128: 1, 192: 3, 256: 5}[bits]
		switch strings.ToLower(m[2]) {
		case "gcm", "ccm":
			in.Primitive, in.Mode = "ae", strings.ToLower(m[2])
		case "cbc", "ecb", "cfb", "ofb", "ctr":
			in.Mode = strings.ToLower(m[2])
		case "":
		default:
			in.Mode = "other"
		}
		return in, true
	}
	if m := hmacRe.FindStringSubmatch(name); m != nil {
		h, ok := catalog[m[1]]
		in := Info{Family: "HMAC", Primitive: "mac", Functions: tag}
		if ok {
			in.Classical, in.NISTQ = h.Classical, h.NISTQ
		}
		return in, true
	}
	return Info{}, false
}

// Vulnerable reports whether the canonical algorithm name is broken by a quantum computer.
func Vulnerable(name string) bool {
	in, ok := Lookup(name)
	return ok && in.Vulnerable
}

// curveName maps the many spellings of a named curve to the suffix used in canonical names
// ("P256", "P384", "P521", "secp256k1"); "" when unknown.
func curveName(s string) string {
	switch strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(s)) {
	case "p256", "prime256v1", "secp256r1", "nistp256", "curvep256":
		return "P256"
	case "p384", "secp384r1", "nistp384", "curvep384":
		return "P384"
	case "p521", "secp521r1", "nistp521", "curvep521":
		return "P521"
	case "secp256k1":
		return "secp256k1"
	}
	return ""
}

// withCurve returns base-curve when the curve is known, else base ("ECDH" + "prime256v1" ->
// "ECDH-P256"). X25519/X448 are returned as their own names.
func withCurve(base, curve string) string {
	switch strings.ToLower(curve) {
	case "x25519", "curve25519":
		return "X25519"
	case "x448", "curve448":
		return "X448"
	}
	if c := curveName(curve); c != "" {
		return base + "-" + c
	}
	return base
}
