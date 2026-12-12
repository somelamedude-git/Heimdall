package handlers

import (
	"Heimdall/utils"
	"io"
	"net/http"
	"sync"
)

type Store struct {
	mu      sync.RWMutex
	secrets map[string][]byte
	DEK     []byte
}

func MakeStore(DEK []byte) *Store {
	return &Store{
		mu:      sync.RWMutex{},
		secrets: make(map[string][]byte),
		DEK:     DEK, // using a DEK, will be encrypted with KEK
	}
}

func (s *Store) PutHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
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
	encrypted, err := utils.EncryptGCM(body, s.DEK)
	if err != nil {
		http.Error(w, "Failed to encrypt secret", http.StatusInternalServerError)
		return
	}
	s.secrets[name] = encrypted
	w.WriteHeader(http.StatusNoContent)
}

func (s *Store) GetHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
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
	decrypted, err := utils.DecryptGCM(enc, s.DEK)
	if err != nil {
		http.Error(w, "Failed to decrypt secret", http.StatusInternalServerError)
		return
	}
	w.Write(decrypted)
}
