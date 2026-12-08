package main

import (
	"io"
	"net/http"
	"sync"
	"time"
)

type Store struct {
	mu      sync.RWMutex
	secrets map[string][]byte
	key     []byte
}

func (s *Store) put(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "Missing name parameter", http.StatusBadRequest)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "Failed to read request body", http.StatusInternalServerError)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	encrypted, err := encryptGCM(body, s.key)
	s.secrets[name] = encrypted
	if err != nil {
		http.Error(w, "Failed to encrypt secret", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Store) get(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "Missing name parameter", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	enc, ok := s.secrets[name]
	if !ok {
		http.Error(w, "Secret not found", http.StatusNotFound)
		return
	}
	decrypted, err := decryptGCM(enc, s.key)
	if err != nil {
		http.Error(w, "Failed to decrypt secret", http.StatusInternalServerError)
		return
	}
	w.Write(decrypted)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", myHandler)
	s := &http.Server{
		Addr:           ":8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	s.ListenAndServe()
}
