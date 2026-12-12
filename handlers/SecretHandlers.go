package handlers

import (
	"Heimdall/utils"
	"io"
	"net/http"
	"sync"
)

type Secret struct {
	EncryptedDEK    []byte
	EncryptedSecret []byte
}

type Store struct {
	mu      sync.RWMutex
	secrets map[string]Secret
}

func MakeStore(DEK []byte) *Store {
	return &Store{
		mu:      sync.RWMutex{},
		secrets: make(map[string]Secret),
	}
}

func (s *Store) PutHandler2(w http.ResponseWriter, r *http.Request, KEK []byte) {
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

	plainDEK := utils.GenerateRandom(32)

	encrypted, err := utils.EncryptGCM(body, plainDEK)
	if err != nil {
		http.Error(w, "Failed to encrypt secret", http.StatusInternalServerError)
		return
	}

	DEK, err := utils.EncryptGCM(plainDEK, KEK)

	if err != nil {
		http.Error(w, "Failed to encrypt DEK", http.StatusInternalServerError)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[name] = Secret{
		EncryptedDEK:    DEK,
		EncryptedSecret: encrypted,
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Store) GetHandler2(w http.ResponseWriter, r *http.Request, KEK []byte) {
	name := r.PathValue("name")
	if name == "" {
		http.Error(w, "Missing name parameter", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	enc, ok := s.secrets[name]
	s.mu.RUnlock()
	
	if !ok {
		http.Error(w, "Secret not found", http.StatusNotFound)
		return
	}
	DEK, err := utils.DecryptGCM(enc.EncryptedDEK, KEK)
	if err != nil {
		http.Error(w, "Failed to decrypt DEK", http.StatusInternalServerError)
		return
	}
	decrypted, err := utils.DecryptGCM(enc.EncryptedSecret, DEK)

	if err != nil {
		http.Error(w, "Failed to decrypt secret", http.StatusInternalServerError)
		return
	}

	w.Write(decrypted)
}
