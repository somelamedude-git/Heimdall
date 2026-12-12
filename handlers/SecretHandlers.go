package handlers

import (
	database "Heimdall/bbolt_db"
	"Heimdall/utils"
	"encoding/json"
	"io"
	"net/http"
	"sync"

	bolt "go.etcd.io/bbolt"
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

func PutHander(w http.ResponseWriter, r *http.Request, KEK []byte) {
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

	secret := Secret{
		EncryptedDEK:    DEK,
		EncryptedSecret: encrypted,
	}

	data, err := json.Marshal(secret)

	if err != nil {
		http.Error(w, "Failed to serialize secret", http.StatusInternalServerError)
	}

	db_error := database.DB.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("Secrets"))
		if err != nil {
			return err
		}

		return b.Put([]byte(name), data)
	})

	if db_error != nil {
		http.Error(w, "Failed to send data into the db", http.StatusInternalServerError)
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Store) GetHandler(w http.ResponseWriter, r *http.Request, KEK []byte) {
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
