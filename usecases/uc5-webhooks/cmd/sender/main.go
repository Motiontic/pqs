// Command uc5-sender signs webhook deliveries with the Go SDK (packages/go/webhooks, ML-DSA-44)
// and posts them to the Python receiver (uc5-receiver, PQL_UC5_RECEIVER_URL).
//
// At start it generates, inside the sandbox, the trusted signing key and a "rogue" key the receiver
// has never seen. Neither secret is ever served or logged.
//
//	GET  /health  ok
//	GET  /keys    {"keys":[{"kid","public"}]}: the trusted public key only (receiver bootstrap)
//	POST /send    {"type": "...", "key": "trusted"|"rogue", "skew_seconds": N}
//	              signs a new event (timestamp now+skew) with that key, posts it to the receiver and
//	              returns {"status", "response", "delivery": {"body", "signature"}}
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Motiontic/pql/packages/go/webhooks"
)

const (
	service  = "uc5-sender"
	maxSkew  = 3600
	maxBody  = 64 << 10
	maxReply = 64 << 10
)

var typeRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

type sender struct {
	trusted, rogue *webhooks.SigningKey
	receiver       string
	client         *http.Client
}

type sendReq struct {
	Type        string `json:"type"`
	Key         string `json:"key"`
	SkewSeconds int64  `json:"skew_seconds"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func eventID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}

func (s *sender) send(w http.ResponseWriter, r *http.Request) {
	var req sendReq
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	if req.Type == "" {
		req.Type = "invoice.paid"
	}
	if !typeRE.MatchString(req.Type) || req.SkewSeconds < -maxSkew || req.SkewSeconds > maxSkew {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad type or skew_seconds"})
		return
	}
	key := s.trusted
	switch req.Key {
	case "", "trusted":
	case "rogue":
		key = s.rogue
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "key must be trusted or rogue"})
		return
	}
	at := time.Now().Add(time.Duration(req.SkewSeconds) * time.Second)
	body, _ := json.Marshal(map[string]any{
		"id":      eventID(),
		"type":    req.Type,
		"created": at.Unix(),
		"data":    map[string]any{"amount": 4200, "currency": "eur"},
	})
	sig, err := webhooks.Sign(key, body, at)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "sign failed"})
		return
	}
	status, reply, err := s.deliver(r, body, sig)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "delivery failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   status,
		"response": reply,
		"kid":      key.KeyID(),
		"delivery": map[string]any{"body": string(body), "signature": sig},
	})
}

func (s *sender) deliver(r *http.Request, body []byte, sig string) (int, any, error) {
	if s.receiver == "" {
		return 0, nil, errors.New("PQL_UC5_RECEIVER_URL not set")
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.receiver+"/webhook", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set(webhooks.Header, sig)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var reply any
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if json.Unmarshal(b, &reply) != nil {
		reply = string(b)
	}
	return resp.StatusCode, reply, nil
}

func main() {
	trusted, err := webhooks.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	rogue, err := webhooks.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	s := &sender{
		trusted:  trusted,
		rogue:    rogue,
		receiver: strings.TrimRight(os.Getenv("PQL_UC5_RECEIVER_URL"), "/"),
		client:   &http.Client{Timeout: 10 * time.Second},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": service})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{
			{"kid": trusted.KeyID(), "public": base64.RawURLEncoding.EncodeToString(trusted.Public())},
		}})
	})
	mux.HandleFunc("POST /send", s.send)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found", "service": service})
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8501"
	}
	srv := &http.Server{Addr: "0.0.0.0:" + port, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("%s listening on :%s (trusted kid %s)", service, port, trusted.KeyID())
	log.Fatal(srv.ListenAndServe())
}
