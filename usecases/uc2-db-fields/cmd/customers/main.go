// Command uc2-customers is a placeholder for uc2. Implemented by L06-seal-data.
// It serves /health so the Witness deployment is healthy before the use case exists.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

const service = "uc2-customers"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8201"
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		if r.URL.Path == "/health" {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": service, "placeholder": true})
			return
		}
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "not implemented", "service": service})
	})
	log.Printf("%s placeholder listening on :%s", service, port)
	log.Fatal(http.ListenAndServe("0.0.0.0:"+port, nil))
}
