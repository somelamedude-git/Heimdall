package handlers

import (
	database "Heimdall/bbolt_db"
	"Heimdall/utils"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
		http.Error(w, "failed to encrypt data", http.StatusInternalServerError)
		return
	}

	DEK, err := utils.EncryptGCM(plainDEK, KEK)

	if err != nil {
		http.Error(w, "Couldn't encrypt DEK", http.StatusInternalServerError)
		return
	}

	secret := Secret{
		EncryptedDEK:    DEK,
		EncryptedSecret: encrypted,
	}

	data, err := json.Marshal(secret)

	err = database.DB.Update(func(tx *bolt.Tx) error {
		secrets, err := tx.CreateBucketIfNotExists([]byte("Secrets"))

		if err != nil {
			return err
		}

		target, err := secrets.CreateBucketIfNotExists([]byte(name))

		if err != nil {
			return err
		}

		cursor := target.Cursor()
		key, _ := cursor.Last()

		var version uint64

		if key != nil {
			version = binary.BigEndian.Uint64(key)
		}

		version++

		newKey := make([]byte, 8)
		binary.BigEndian.PutUint64(newKey, version)

		return target.Put(newKey, data)
	})

	if err != nil {
		http.Error(w, "Error updating database", http.StatusInternalServerError)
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
		b := tx.Bucket([]byte("Secrets"))
		if b == nil {
			return fmt.Errorf("secret not found")
		}

		data := b.Get([]byte(name))
		if data == nil {
			return fmt.Errorf("secret not found")
		}

		var secret Secret
		if err := json.Unmarshal(data, &secret); err != nil {
			return err
		}

		encrypted_DEK = secret.EncryptedDEK
		encrypted_data = secret.EncryptedSecret
		return nil
	})

	if err != nil {
		if err.Error() == "secret not found" {
			http.Error(w, "Secret not found", http.StatusNotFound)
			return
		}
		http.Error(w, "Failed to retrieve secret", http.StatusInternalServerError)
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
		return
	}

	w.Write(plain_data)
}
