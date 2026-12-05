package core

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// Keys, keysets and every private-key type in this package never print their secrets. Every fmt verb (%v %+v %#v %s %q %x ...), String,
// GoString and slog show only the kid, suite, status and "secret: <redacted>". Value receivers,
// so a Key or Keyset printed by value is covered too.

// Redacted is what a printed key shows instead of its secret.
const Redacted = "<redacted>"

func (k Key) summary() string {
	sec := "none"
	if k.secret != nil {
		sec = Redacted
	}
	return "Key{kid: " + k.KidHex() + ", suite: " + k.Suite.String() + ", status: " + string(k.Status) +
		", secret: " + sec + "}"
}

// String describes the key without its secret.
func (k Key) String() string { return k.summary() }

// GoString is String: %#v never dumps the fields.
func (k Key) GoString() string { return k.summary() }

// Format writes the redacted description for every verb (%q quotes it).
func (k Key) Format(f fmt.State, verb rune) { writeRedacted(f, verb, k.summary()) }

// LogValue gives slog the kid, suite, status and a redacted secret.
func (k Key) LogValue() slog.Value {
	sec := "none"
	if k.secret != nil {
		sec = Redacted
	}
	return slog.GroupValue(
		slog.String("kid", k.KidHex()),
		slog.String("suite", k.Suite.String()),
		slog.String("status", string(k.Status)),
		slog.String("secret", sec),
	)
}

func (ks Keyset) summary() string {
	var b strings.Builder
	b.WriteString("Keyset{purpose: " + string(ks.Purpose) + ", keys: [")
	for i, k := range ks.Keys {
		if i > 0 {
			b.WriteString(", ")
		}
		if k == nil {
			b.WriteString("<nil>")
			continue
		}
		b.WriteString(k.summary())
	}
	b.WriteString("]}")
	return b.String()
}

// String describes the keyset without any secret.
func (ks Keyset) String() string { return ks.summary() }

// GoString is String: %#v never dumps the fields.
func (ks Keyset) GoString() string { return ks.summary() }

// Format writes the redacted description for every verb (%q quotes it).
func (ks Keyset) Format(f fmt.State, verb rune) { writeRedacted(f, verb, ks.summary()) }

// LogValue gives slog the purpose and each key's kid, suite, status and a redacted secret.
func (ks Keyset) LogValue() slog.Value {
	keys := make([]string, 0, len(ks.Keys))
	for _, k := range ks.Keys {
		if k != nil {
			keys = append(keys, k.summary())
		}
	}
	return slog.GroupValue(slog.String("purpose", string(ks.Purpose)), slog.Any("keys", keys))
}

// writeRedacted writes s for any verb; %q quotes it. Other verbs (%x, %d, ...) still print s,
// never the fields.
func writeRedacted(f fmt.State, verb rune, s string) {
	if verb == 'q' {
		s = strconv.Quote(s)
	}
	fmt.Fprint(f, s)
}

// secretBytes holds a key's secret bytes two pointers away from the Key. fmt cannot call
// Key.Format on a Key held by value in an unexported field, so it prints the fields through
// reflection; with a verb a pointer does not support (%s, %q) it even prints the struct one
// pointer away. Two pointers keep the bytes out of every such print: the Key shows *secretBytes,
// and *secretBytes shows only the address of the slice. Printed directly it shows "<redacted>".
type secretBytes struct{ p *[]byte }

func newSecretBytes(b []byte) *secretBytes {
	c := append([]byte(nil), b...)
	return &secretBytes{p: &c}
}

func (s secretBytes) String() string                   { return Redacted }
func (s secretBytes) GoString() string                 { return Redacted }
func (s secretBytes) Format(f fmt.State, verb rune)    { writeRedacted(f, verb, Redacted) }
func (s secretBytes) LogValue() slog.Value             { return slog.StringValue(Redacted) }
func (x XWingPrivate) String() string                  { return "XWingPrivate{secret: " + Redacted + "}" }
func (x XWingPrivate) GoString() string                { return x.String() }
func (x XWingPrivate) Format(f fmt.State, verb rune)   { writeRedacted(f, verb, x.String()) }
func (x XWingPrivate) LogValue() slog.Value            { return redactedLog("XWingPrivate") }
func (x HighKEMPrivate) String() string                { return "HighKEMPrivate{secret: " + Redacted + "}" }
func (x HighKEMPrivate) GoString() string              { return x.String() }
func (x HighKEMPrivate) Format(f fmt.State, verb rune) { writeRedacted(f, verb, x.String()) }
func (x HighKEMPrivate) LogValue() slog.Value          { return redactedLog("HighKEMPrivate") }
func (x CNSAKEMPrivate) String() string                { return "CNSAKEMPrivate{secret: " + Redacted + "}" }
func (x CNSAKEMPrivate) GoString() string              { return x.String() }
func (x CNSAKEMPrivate) Format(f fmt.State, verb rune) { writeRedacted(f, verb, x.String()) }
func (x CNSAKEMPrivate) LogValue() slog.Value          { return redactedLog("CNSAKEMPrivate") }
func (c CompositePrivate) String() string              { return "CompositePrivate{secret: " + Redacted + "}" }
func (c CompositePrivate) GoString() string            { return c.String() }
func (c CompositePrivate) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb, c.String())
}
func (c CompositePrivate) LogValue() slog.Value { return redactedLog("CompositePrivate") }
func (c Composite87Private) String() string     { return "Composite87Private{secret: " + Redacted + "}" }
func (c Composite87Private) GoString() string   { return c.String() }
func (c Composite87Private) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb, c.String())
}
func (c Composite87Private) LogValue() slog.Value { return redactedLog("Composite87Private") }
func (c MLDSA87Private) String() string           { return "MLDSA87Private{secret: " + Redacted + "}" }
func (c MLDSA87Private) GoString() string         { return c.String() }
func (c MLDSA87Private) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb, c.String())
}
func (c MLDSA87Private) LogValue() slog.Value { return redactedLog("MLDSA87Private") }
func (t TokenPrivate) String() string         { return "TokenPrivate{secret: " + Redacted + "}" }
func (t TokenPrivate) GoString() string       { return t.String() }
func (t TokenPrivate) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb, t.String())
}
func (t TokenPrivate) LogValue() slog.Value { return redactedLog("TokenPrivate") }

func redactedLog(typ string) slog.Value {
	return slog.GroupValue(slog.String("type", typ), slog.String("secret", Redacted))
}
