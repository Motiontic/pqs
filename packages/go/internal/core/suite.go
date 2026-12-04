package core

// Suites and their per-suite sizes (spec/suites.md, section 8).

// Suite is a PQS suite id (the 2-byte field in PQS1 envelopes and PQSG signatures).
type Suite uint16

// Suite ids (spec/suites.md).
const (
	SuiteDefault Suite = 0x0001
	SuiteHigh    Suite = 0x0002
	SuiteCNSA    Suite = 0x0003
	SuiteLegacy  Suite = 0x00FF

	SuiteDefaultName = "PQS-DEFAULT"
	SuiteHighName    = "PQS-HIGH"
	SuiteCNSAName    = "PQS-CNSA"
)

// suiteInfo holds what differs between the suites this SDK implements.
type suiteInfo struct {
	name       string
	sealSecret int // seal secret key length
	kemCT      int // KEM ciphertext length in a PQS1 envelope
	signSecret int // sign secret key length
	sigBody    int // PQSG length minus the 15-byte header
	token      bool
}

var suites = map[Suite]suiteInfo{
	SuiteDefault: {SuiteDefaultName, XWingSeedLen, XWingCTLen, CompositeSeedLen, CompositeSigLen, true},
	SuiteHigh:    {SuiteHighName, HighKEMSecretLen, HighKEMCTLen, Composite87SecretLen, Composite87SigLen, false},
	SuiteCNSA:    {SuiteCNSAName, MLKEM1024SeedLen, MLKEM1024CTLen, MLDSA87SeedLen, MLDSA87SigLen, false},
}

// Known reports whether s is a suite this SDK implements for seal/sign (PQS-LEGACY is not).
func (s Suite) Known() bool { _, ok := suites[s]; return ok }

// String returns the suite name ("PQS-DEFAULT", "PQS-HIGH", "PQS-CNSA"), or a hex id for others.
func (s Suite) String() string {
	if i, ok := suites[s]; ok {
		return i.name
	}
	const hexd = "0123456789abcdef"
	return string([]byte{'0', 'x', hexd[s>>12&15], hexd[s>>8&15], hexd[s>>4&15], hexd[s&15]})
}

// ParseSuite returns the suite with the given name. Only PQS-DEFAULT, PQS-HIGH and PQS-CNSA are
// accepted; PQS-LEGACY never appears in a seal, sign or token keyset (spec/keyset.md section 4).
func ParseSuite(name string) (Suite, bool) {
	for id, i := range suites {
		if i.name == name {
			return id, true
		}
	}
	return 0, false
}

// SealHeaderLenFor is the PQS1 header length (magic through nonce) for a known suite.
func SealHeaderLenFor(s Suite) int { return 4 + 1 + 2 + KidLen + suites[s].kemCT + NonceLen }

// SealMinLenFor is the length of a PQS1 envelope of the empty plaintext for a known suite.
func SealMinLenFor(s Suite) int { return SealHeaderLenFor(s) + TagLen + CommitLen }

// SigLenFor is the exact PQSG length for a known suite.
func SigLenFor(s Suite) int { return SigHeaderLen + suites[s].sigBody }

// KEMCTLenFor is the KEM ciphertext length for a known suite.
func KEMCTLenFor(s Suite) int { return suites[s].kemCT }
