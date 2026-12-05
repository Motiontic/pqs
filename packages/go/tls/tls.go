// Package tls turns on hybrid post-quantum TLS 1.3 (X25519MLKEM768) for Go's crypto/tls.
// The Go standard library does all the cryptography; this package only configures it.
//
//	cfg, err := pqltls.ServerOptions(&tls.Config{Certificates: certs}, pqltls.Options{})
//	cfg, err := pqltls.ClientConfig(&tls.Config{RootCAs: pool, ServerName: "api"}, pqltls.Options{})
//
// Key exchange is X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, codepoint 0x11EC) and TLS 1.3 is the
// minimum, because hybrid groups only exist in TLS 1.3.
//
// Fallback flag: Options{Fallback: true} also allows classical X25519, for peers that do not speak
// X25519MLKEM768 yet. It is off by default: a peer that cannot do the hybrid group fails the
// handshake (fail closed). With fallback on, the hybrid group is still chosen whenever both sides
// support it; fallback only changes what happens with a classical-only peer.
//
// FIPS mode (package fips): X25519 is not FIPS-approved, so the helpers never offer
// X25519MLKEM768 or X25519. They offer SecP256r1MLKEM768 (FIPSHybridGroup, codepoint 0x11EB)
// instead, and with Fallback classical P-256 (FIPSFallbackGroup).
//
// NegotiatedGroup(conn.ConnectionState()) reports the group on either end of a finished handshake.
package tls

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/Motiontic/pqs/packages/go/fips"
)

// HybridGroup is the hybrid key-exchange group PQL turns on.
const HybridGroup = tls.X25519MLKEM768

// FallbackGroup is the classical group allowed only with Options.Fallback.
const FallbackGroup = tls.X25519

// FIPSHybridGroup is the hybrid group PQL turns on in FIPS mode, in place of HybridGroup.
const FIPSHybridGroup = tls.SecP256r1MLKEM768

// FIPSFallbackGroup is the classical group Options.Fallback allows in FIPS mode.
const FIPSFallbackGroup = tls.CurveP256

// ErrConfig is returned (wrapped) when a base config would weaken the hybrid settings.
var ErrConfig = errors.New("pql: invalid tls config")

// Options are the PQL settings layered on a crypto/tls Config.
type Options struct {
	// Fallback also allows a classical group (X25519; P-256 in FIPS mode) when the peer has no
	// hybrid group. Default false.
	Fallback bool
}

// Groups returns the key-exchange groups for these options, most preferred first. In FIPS mode
// they are SecP256r1MLKEM768 (and P-256 with Fallback); X25519MLKEM768 is never offered.
func Groups(o Options) []tls.CurveID {
	if fips.Enabled() {
		if o.Fallback {
			return []tls.CurveID{FIPSHybridGroup, FIPSFallbackGroup}
		}
		return []tls.CurveID{FIPSHybridGroup}
	}
	if o.Fallback {
		return []tls.CurveID{HybridGroup, FallbackGroup}
	}
	return []tls.CurveID{HybridGroup}
}

func hybrid(base *tls.Config, o Options, what string) (*tls.Config, error) {
	var c *tls.Config
	if base == nil {
		c = &tls.Config{}
	} else {
		c = base.Clone()
	}
	// GetConfigForClient hands back a whole per-connection Config that replaces this one,
	// CurvePreferences and MinVersion included, so the hybrid group could not be enforced.
	if c.GetConfigForClient != nil {
		return nil, fmt.Errorf("%w: %s cannot enforce the key-exchange groups of a GetConfigForClient config; leave it nil", ErrConfig, what)
	}
	if len(c.CurvePreferences) != 0 {
		return nil, fmt.Errorf("%w: %s sets the key-exchange groups; leave CurvePreferences empty", ErrConfig, what)
	}
	if c.MaxVersion != 0 && c.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: %s requires TLS 1.3 (MaxVersion is lower)", ErrConfig, what)
	}
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = Groups(o)
	return c, nil
}

// ServerOptions returns a copy of base (nil for an empty config) with TLS 1.3 and the hybrid group.
func ServerOptions(base *tls.Config, o Options) (*tls.Config, error) {
	return hybrid(base, o, "tls.ServerOptions")
}

// ClientConfig returns a copy of base (nil for an empty config) with TLS 1.3 and the hybrid group.
// It refuses a base that turns certificate verification off.
func ClientConfig(base *tls.Config, o Options) (*tls.Config, error) {
	if base != nil && base.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: tls.ClientConfig does not turn off certificate verification", ErrConfig)
	}
	return hybrid(base, o, "tls.ClientConfig")
}

// NegotiatedGroup names the key-exchange group of a finished handshake, e.g. "X25519MLKEM768",
// or "" when there is none (handshake not complete).
func NegotiatedGroup(cs tls.ConnectionState) string {
	if !cs.HandshakeComplete || cs.CurveID == 0 {
		return ""
	}
	return cs.CurveID.String()
}
