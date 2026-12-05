package tls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Motiontic/pqs/packages/go/fips"
)

// groups returns the hybrid and classical groups the helpers use in the current mode.
func groups() (hybrid, classical tls.CurveID) {
	if fips.Enabled() {
		return FIPSHybridGroup, FIPSFallbackGroup
	}
	return HybridGroup, FallbackGroup
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pql-test"},
		DNSNames:     []string{"pql-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

// handshake runs both ends over an in-memory pipe and returns each side's negotiated group.
func handshake(t *testing.T, srv, cli *tls.Config) (string, string, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	type res struct {
		group string
		err   error
	}
	ch := make(chan res, 1)
	go func() {
		s := tls.Server(a, srv)
		err := s.Handshake()
		if err != nil {
			a.Close()
		}
		ch <- res{NegotiatedGroup(s.ConnectionState()), err}
	}()
	c := tls.Client(b, cli)
	cerr := c.Handshake()
	if cerr != nil {
		b.Close()
	}
	sr := <-ch
	if cerr != nil {
		return "", sr.group, cerr
	}
	return NegotiatedGroup(c.ConnectionState()), sr.group, sr.err
}

func configs(t *testing.T, srvFallback, cliFallback bool) (*tls.Config, *tls.Config) {
	cert, pool := testCert(t)
	srv, err := ServerOptions(&tls.Config{Certificates: []tls.Certificate{cert}}, Options{Fallback: srvFallback})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ClientConfig(&tls.Config{RootCAs: pool, ServerName: "pql-test"}, Options{Fallback: cliFallback})
	if err != nil {
		t.Fatal(err)
	}
	return srv, cli
}

func classical(cli *tls.Config) *tls.Config {
	c := cli.Clone()
	_, cl := groups()
	c.CurvePreferences = []tls.CurveID{cl}
	return c
}

func TestDefaultsAreHybridOnly(t *testing.T) {
	hy, cl := groups()
	srv, cli := configs(t, false, false)
	for _, c := range []*tls.Config{srv, cli} {
		if c.MinVersion != tls.VersionTLS13 {
			t.Errorf("MinVersion = %x", c.MinVersion)
		}
		if len(c.CurvePreferences) != 1 || c.CurvePreferences[0] != hy {
			t.Errorf("CurvePreferences = %v", c.CurvePreferences)
		}
	}
	if g := Groups(Options{Fallback: true}); len(g) != 2 || g[0] != hy || g[1] != cl {
		t.Errorf("fallback groups = %v", g)
	}
}

func TestBaseIsNotMutated(t *testing.T) {
	base := &tls.Config{ServerName: "x"}
	if _, err := ClientConfig(base, Options{}); err != nil {
		t.Fatal(err)
	}
	if base.MinVersion != 0 || base.CurvePreferences != nil {
		t.Error("base config was changed")
	}
	if c, err := ServerOptions(nil, Options{}); err != nil || c.MinVersion != tls.VersionTLS13 {
		t.Errorf("nil base: %v %v", c, err)
	}
}

func TestRejectsWeakeningBase(t *testing.T) {
	for name, fn := range map[string]func() error{
		"curves": func() error {
			_, e := ServerOptions(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, Options{})
			return e
		},
		"tls12":    func() error { _, e := ServerOptions(&tls.Config{MaxVersion: tls.VersionTLS12}, Options{}); return e },
		"insecure": func() error { _, e := ClientConfig(&tls.Config{InsecureSkipVerify: true}, Options{}); return e },
		"getConfigForClient": func() error {
			_, e := ServerOptions(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return &tls.Config{}, nil
			}}, Options{})
			return e
		},
	} {
		if err := fn(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: want ErrConfig, got %v", name, err)
		}
	}
}

func TestHybridNegotiated(t *testing.T) {
	hy, _ := groups()
	for _, cf := range []bool{false, true} {
		srv, cli := configs(t, false, cf)
		c, s, err := handshake(t, srv, cli)
		if err != nil || c != hy.String() || s != hy.String() {
			t.Errorf("client fallback=%v: client %q server %q err %v", cf, c, s, err)
		}
	}
}

func TestFallbackOffRefusesClassicalClient(t *testing.T) {
	srv, cli := configs(t, false, false)
	if _, _, err := handshake(t, srv, classical(cli)); err == nil {
		t.Fatal("classical-only client was accepted by a hybrid-only server")
	}
}

func TestFallbackOnAcceptsClassicalClient(t *testing.T) {
	hy, cl := groups()
	srv, cli := configs(t, true, false)
	c, s, err := handshake(t, srv, classical(cli))
	if err != nil || c != cl.String() || s != cl.String() {
		t.Errorf("client %q server %q err %v", c, s, err)
	}
	c, s, err = handshake(t, srv, cli)
	if err != nil || c != hy.String() || s != hy.String() {
		t.Errorf("hybrid client vs fallback server: client %q server %q err %v", c, s, err)
	}
}

func TestNegotiatedGroupBeforeHandshake(t *testing.T) {
	if g := NegotiatedGroup(tls.ConnectionState{}); g != "" {
		t.Errorf("got %q", g)
	}
}

// A client that supports the hybrid but lists X25519 first still gets the hybrid from a fallback
// server: the server's preference wins, not the client's first key share.
func TestFallbackServerPrefersHybridOverClientOrder(t *testing.T) {
	hy, cl := groups()
	srv, cli := configs(t, true, true)
	cli.CurvePreferences = []tls.CurveID{cl, hy}
	c, s, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	if c != hy.String() || s != hy.String() {
		t.Fatalf("got client=%s server=%s, want %s on both", c, s, hy)
	}
}

// FIPS mode never offers X25519MLKEM768 or X25519, and a PQL server in FIPS mode refuses a client
// that has only X25519MLKEM768.
func TestFIPSGroups(t *testing.T) {
	if !fips.Enabled() {
		t.Skip("FIPS mode is off (run with GODEBUG=fips140=on)")
	}
	for _, fb := range []bool{false, true} {
		g := Groups(Options{Fallback: fb})
		if slices.Contains(g, tls.X25519MLKEM768) || slices.Contains(g, tls.X25519) || g[0] != tls.SecP256r1MLKEM768 {
			t.Errorf("fallback=%v: FIPS groups %v", fb, g)
		}
	}
	srv, cli := configs(t, true, false)
	x := cli.Clone()
	x.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if _, _, err := handshake(t, srv, x); err == nil {
		t.Fatal("FIPS-mode server accepted an X25519MLKEM768-only client")
	}
}
