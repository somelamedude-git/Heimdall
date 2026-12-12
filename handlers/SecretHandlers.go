package handlers

import (
	database "Heimdall/bbolt_db"
	"Heimdall/utils"
	"encoding/json"
	"io"
	"net/http"

	bolt "go.etcd.io/bbolt"
)

type Secret struct {
	EncryptedDEK    []byte
	EncryptedSecret []byte
}

func PutHandler(w http.ResponseWriter, r *http.Request, KEK []byte) {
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
		return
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
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func GetHandler(w http.ResponseWriter, r *http.Request, KEK []byte) {
	name := r.PathValue("name")
	if name == "" {
		http.Error(w, "Missing name parameter", http.StatusBadRequest)
		return
	}

	var encrypted_DEK []byte
	var encrypted_data []byte

	err := database.DB.View(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("Secrets"))
		if err != nil {
			return err
		}

		data := b.Get([]byte(name))
		var secret Secret

		err = json.Unmarshal(data, &secret)

		if err != nil {
			return err
		}

		encrypted_DEK = secret.EncryptedDEK
		encrypted_data = secret.EncryptedSecret
		return nil
	})

	if err != nil {
		http.Error(w, "issues, will elaborate later", http.StatusInternalServerError)
		return
	}

	DDEK, err := utils.DecryptGCM(encrypted_DEK, KEK)

	if err != nil {
		http.Error(w, "Could't decrypt DEK", http.StatusInternalServerError)
		return
	}

	plain_data, err := utils.DecryptGCM(encrypted_data, DDEK)
	if err != nil {
		http.Error(w, "Failed to decrypt data", http.StatusInternalServerError)
	}

	w.Write(plain_data)
}
