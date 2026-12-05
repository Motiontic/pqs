package core

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// Keys and keysets never print their secrets. Every fmt verb (%v %+v %#v %s %q %x ...), String,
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
