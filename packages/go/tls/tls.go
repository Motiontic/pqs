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
// NegotiatedGroup(conn.ConnectionState()) reports the group on either end of a finished handshake.
package tls

import (
	"crypto/tls"
	"errors"
	"fmt"
)

// HybridGroup is the hybrid key-exchange group PQL turns on.
const HybridGroup = tls.X25519MLKEM768

// FallbackGroup is the classical group allowed only with Options.Fallback.
const FallbackGroup = tls.X25519

// ErrConfig is returned (wrapped) when a base config would weaken the hybrid settings.
var ErrConfig = errors.New("pql: invalid tls config")

// Options are the PQL settings layered on a crypto/tls Config.
type Options struct {
	// Fallback also allows classical X25519 when the peer has no X25519MLKEM768. Default false.
	Fallback bool
}

// Groups returns the key-exchange groups for these options, most preferred first.
func Groups(o Options) []tls.CurveID {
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
