// Command uc6-tls-client is the Go side of uc6: it opens TLS connections to uc6-tls-server with
// pqs tls.ClientConfig and reports what was negotiated and how long the handshakes took.
//
//	GET /health
//	GET /handshake?client=hybrid|fallback|classical&server=strict|fallback&n=1..50
//
// client: hybrid    pqstls.ClientConfig(Options{})                X25519MLKEM768 only
//
//	fallback  pqstls.ClientConfig(Options{Fallback: true})  X25519MLKEM768, then X25519
//	classical a legacy client: X25519 only (no PQS), to exercise the server's fallback flag
//
// server: the TLS server name, which picks the server's policy (see server.js).
//
// The server's certificate comes from its /cert endpoint over the internal network; see README.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"time"

	pqstls "github.com/Motiontic/pqs/packages/go/tls"
)

const service = "uc6-tls-client"

var serverNames = map[string]string{"strict": "uc6-tls-server", "fallback": "fallback.uc6-tls-server"}

type target struct {
	httpBase *url.URL
	addr     string
}

func serverTarget() (*target, error) {
	raw := os.Getenv("PQS_UC6_TLS_SERVER_URL")
	if raw == "" {
		raw = "http://127.0.0.1:8601"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("PQS_UC6_TLS_SERVER_URL %q is not an http URL", raw)
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return &target{httpBase: &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port)}, addr: net.JoinHostPort(host, port)}, nil
}

// trust fetches the server's certificate and makes it the only root. It is fetched per request, so
// a restarted server (new throwaway certificate) keeps working.
func trust(ctx context.Context, t *target) (*x509.CertPool, string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, t.httpBase.String()+"/cert", nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch server certificate: %w", err)
	}
	defer resp.Body.Close()
	pemBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("fetch server certificate: status %d %v", resp.StatusCode, err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pemBytes) {
		return nil, "", errors.New("server certificate is not PEM")
	}
	sum := sha256.Sum256(pemBytes)
	return p, hex.EncodeToString(sum[:8]), nil
}

func clientTLS(kind, serverName string, roots *x509.CertPool) (*tls.Config, error) {
	base := &tls.Config{RootCAs: roots, ServerName: serverName}
	switch kind {
	case "hybrid":
		return pqstls.ClientConfig(base, pqstls.Options{})
	case "fallback":
		return pqstls.ClientConfig(base, pqstls.Options{Fallback: true})
	case "classical":
		base.MinVersion = tls.VersionTLS13
		base.CurvePreferences = []tls.CurveID{tls.X25519}
		return base, nil
	}
	return nil, fmt.Errorf("unknown client %q", kind)
}

type whoami struct {
	TLS      bool   `json:"tls"`
	Group    string `json:"group"`
	Mode     string `json:"mode"`
	Protocol string `json:"protocol"`
	Cipher   string `json:"cipher"`
}

// one dials, handshakes (timed) and, if ask is set, asks the server for /whoami on the same conn.
func one(ctx context.Context, addr string, cfg *tls.Config, ask bool) (time.Duration, string, *whoami, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, "", nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	c := tls.Client(raw, cfg)
	start := time.Now()
	if err := c.HandshakeContext(ctx); err != nil {
		return 0, "", nil, err
	}
	took := time.Since(start)
	group := pqstls.NegotiatedGroup(c.ConnectionState())
	if !ask {
		return took, group, nil, nil
	}
	if _, err := io.WriteString(c, "GET /whoami HTTP/1.1\r\nHost: "+cfg.ServerName+"\r\nConnection: close\r\n\r\n"); err != nil {
		return took, group, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return took, group, nil, err
	}
	defer resp.Body.Close()
	var w whoami
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&w); err != nil {
		return took, group, nil, err
	}
	return took, group, &w, nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func stats(ds []time.Duration) map[string]any {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	p95 := s[(len(s)*95+99)/100-1]
	return map[string]any{"n": len(s), "min_ms": ms(s[0]), "median_ms": ms(s[len(s)/2]), "p95_ms": ms(p95), "max_ms": ms(s[len(s)-1]), "mean_ms": ms(sum / time.Duration(len(s)))}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func handshake(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := q.Get("client")
	mode := q.Get("server")
	serverName, ok := serverNames[mode]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "server must be strict or fallback"})
		return
	}
	n := 1
	if s := q.Get("n"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 || v > 50 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "n must be 1..50"})
			return
		}
		n = v
	}
	t, err := serverTarget()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	roots, fp, err := trust(ctx, t)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	cfg, err := clientTLS(kind, serverName, roots)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	out := map[string]any{"client": kind, "server_mode": mode, "server_name": serverName, "offered": groupNames(cfg.CurvePreferences), "cert_sha256_prefix": fp}
	var lat []time.Duration
	for i := 0; i < n; i++ {
		took, group, who, err := one(ctx, t.addr, cfg, i == 0)
		if err != nil {
			out["ok"] = false
			out["error"] = err.Error()
			writeJSON(w, http.StatusOK, out)
			return
		}
		lat = append(lat, took)
		if i == 0 {
			out["group"] = group
			out["server_reported"] = who
		}
	}
	out["ok"] = true
	out["handshake"] = stats(lat)
	log.Printf("%s: client=%s server=%s group=%v median=%vms", service, kind, mode, out["group"], out["handshake"].(map[string]any)["median_ms"])
	writeJSON(w, http.StatusOK, out)
}

func groupNames(ids []tls.CurveID) []string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = id.String()
	}
	return s
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8602"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": service})
	})
	mux.HandleFunc("GET /handshake", handshake)
	srv := &http.Server{Addr: "0.0.0.0:" + port, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("%s listening on :%s", service, port)
	log.Fatal(srv.ListenAndServe())
}
