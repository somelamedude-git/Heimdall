package handlers

import (
	database "Heimdall/bbolt_db"
	"Heimdall/utils"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

type Secret struct {
	EncryptedDEK    []byte
	EncryptedSecret []byte
	Tombstone       bool
	createdAt       time.Time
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
		Tombstone:       false,
		createdAt:       time.Now(),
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

	versionStr := r.URL.Query().Get("version")
	var key []byte

	if versionStr != "" {
		version, err := strconv.ParseUint(versionStr, 10, 64)
		if err != nil {
			http.Error(w, "Invalid version parameter", http.StatusBadRequest)
			return
		}

		key = make([]byte, 8)
		binary.BigEndian.PutUint64(key, version)
	}

	var encryptedData []byte
	var encryptedDEK []byte

	err := database.DB.View(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))

		if secrets == nil {
			return fmt.Errorf("secret not found")
		}

		target := secrets.Bucket([]byte(name))
		if target == nil {
			return fmt.Errorf("secret does not exist")
		}

		if versionStr == "" {
			cursor := target.Cursor()
			key, _ = cursor.Last()

			if key == nil {
				return fmt.Errorf("no versions found")
			}
		}

		data := target.Get(key)
		if data == nil {
			return fmt.Errorf("version does not exist")
		}

		var secret Secret
		if err := json.Unmarshal(data, &secret); err != nil {
			return err
		}

		encryptedDEK = secret.EncryptedDEK
		encryptedData = secret.EncryptedSecret

		return nil
	})

	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	DDEK, err := utils.DecryptGCM(encryptedDEK, KEK)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}

	plainData, err := utils.DecryptGCM(encryptedData, DDEK)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}

	w.Write(plainData)
}

func DestroyHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	if name == "" {
		http.Error(w, "Missing secret name", http.StatusBadRequest)
		return
	}

	versionStr := r.URL.Query().Get("version")

	var version uint64

	if versionStr != "" {
		parsed, err := strconv.ParseUint(versionStr, 10, 64)
		if err != nil || parsed == 0 {
			http.Error(w, "Invalid version number", http.StatusBadRequest)
			return
		}
		version = parsed
	}

	err := database.DB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("Secrets"))
		if b == nil {
			return errors.New("secrets bucket not found")
		}

		target := b.Bucket([]byte(name))
		if target == nil {
			return errors.New("secret not found")
		}

		if versionStr == "" {
			cursor := target.Cursor()
			key, _ := cursor.Last()

			if key == nil {
				return errors.New("no versions available")
			}

			if len(key) != 8 {
				return errors.New("invalid version key")
			}

			version = binary.BigEndian.Uint64(key)
		}

		key := make([]byte, 8)
		binary.BigEndian.PutUint64(key, version)

		if target.Get(key) == nil {
			return errors.New("version not found")
		}

		return target.Delete(key)
	})

	if err != nil {
		switch err.Error() {
		case "secrets bucket not found",
			"secret not found",
			"no versions available",
			"version not found":
			http.Error(w, err.Error(), http.StatusNotFound)
		default:
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func DeleteHandler(w http.ResponseWriter, r *http.Request) { // when no version has been specified
	name := r.PathValue("name")

	if name == "" {
		http.Error(w, "Missing secret name", http.StatusBadRequest)
		return
	}

	secret := Secret{
		EncryptedDEK:    nil,
		EncryptedSecret: nil,
		createdAt:       time.Now(),
		Tombstone:       true,
	}

	data, err := json.Marshal(secret)

	if err != nil {
		return
	}

	err = database.DB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("Secrets"))

		if b == nil {
			return fmt.Errorf("Bucket not found")
		}

		target := b.Bucket([]byte(name))

		if target == nil {
			return fmt.Errorf("record does not exist")
		}

		cursor := target.Cursor()
		key, _ := cursor.Last()

		var version uint64

		if key != nil {
			version = binary.BigEndian.Uint64(key)
		}

		version++

		var key_ []byte
		binary.BigEndian.PutUint64(key_, version)

		return target.Put(key_, data)
	})
}
