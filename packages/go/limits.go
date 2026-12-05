package pql

// Input limits (spec/limits.md). TS, Python and Go enforce the same numbers. An input over its
// limit fails with the module's normal error (ErrOpen for open, ErrVerify for verify, ...) before
// any decode, parse, allocation sized by the input, or crypto. Files and stdin are read at most
// limit + 1 bytes.
const (
	// MaxPlaintext is the largest plaintext seal and seal_batch take (64 MiB). Larger data uses
	// package stream. Open rejects an envelope longer than its suite's minimum + MaxPlaintext.
	MaxPlaintext = 64 << 20
	// MaxSealText is the longest "pql1." text form: 5 + ceil(4 * (1740 + MaxPlaintext) / 3).
	MaxSealText = 89480811
	// MaxSigText is the longest "pqlg." text form: 5 + ceil(4 * 4738 / 3) (PQL-HIGH).
	MaxSigText = 6323
	// MaxKeysetBytes is the largest keyset JSON (1 MiB).
	MaxKeysetBytes = 1 << 20
	// MaxTokenBytes is the longest token (compact JWS) or reference cookie (64 KiB).
	MaxTokenBytes = 64 << 10
	// MaxWebhookHeaderBytes is the longest PQL-Webhook-Signature header (8 KiB).
	MaxWebhookHeaderBytes = 8 << 10
	// MaxJWKSBytes is the largest legacy JWKS JSON (1 MiB).
	MaxJWKSBytes = 1 << 20
	// MaxJWTBytes is the longest legacy JWT (64 KiB).
	MaxJWTBytes = 64 << 10
	// MinRSABits and MaxRSABits bound a legacy RSA modulus.
	MinRSABits = 2048
	MaxRSABits = 8192
	// MaxAuditCallBytes is the largest signed tool call JSON (512 KiB).
	MaxAuditCallBytes = 512 << 10
	// MaxAuditLineBytes is the longest audit log line (1 MiB, without its "\n").
	MaxAuditLineBytes = 1 << 20
	// MaxPolicyBytes is the largest policy file (64 KiB).
	MaxPolicyBytes = 64 << 10
)
