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
	"regexp"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

type Secret struct {
	EncryptedDEK    []byte
	EncryptedSecret []byte
	Tombstone       bool
	CreatedAt       time.Time
}

var (
	errNotFound        = errors.New("secret not found")
	errVersionNotFound = errors.New("version not found")
	errTombstoned      = errors.New("secret has been deleted")
	errNoVersions      = errors.New("no versions found")
	errBadVersionKey   = errors.New("invalid version key")
)

const maxBodySize = 64 * 1024 // 64 KB
const maxNameLen = 128

var validName = regexp.MustCompile(`^[a-zA-Z0-9\-_./]+$`)

func validateName(name string) (string, int) {
	if name == "" {
		return "Missing name parameter", http.StatusBadRequest
	}
	if len(name) > maxNameLen {
		return fmt.Sprintf("Name exceeds maximum length of %d characters", maxNameLen), http.StatusBadRequest
	}
	if !validName.MatchString(name) {
		return "Name contains invalid characters (allowed: a-z A-Z 0-9 - _ . /)", http.StatusBadRequest
	}
	return "", 0
}

func PutHandler(w http.ResponseWriter, r *http.Request, KEK []byte) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err != nil {
		if err.Error() == "http: request body too large" {
			http.Error(w, "Request body exceeds 64 KB limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Failed to read request body", http.StatusInternalServerError)
		}
		return
	}

	plainDEK := utils.GenerateRandom(32)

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

		currTime := time.Now()

		DEKAAD := utils.BuildAAD(name, currTime, version, "DEK")
		DEK, err := utils.EncryptGCM(plainDEK, KEK, DEKAAD)

		if err != nil {
			return err
		}

		AAD := utils.BuildAAD(name, currTime, version, "data")
		encrypted, err := utils.EncryptGCM(body, plainDEK, AAD)

		if err != nil {
			return err
		}

		secret := Secret{
			EncryptedDEK:    DEK,
			EncryptedSecret: encrypted,
			Tombstone:       false,
			CreatedAt:       currTime,
		}

		data, err := json.Marshal(secret)

		if err != nil {
			return err
		}

		newKey := make([]byte, 8)
		binary.BigEndian.PutUint64(newKey, version)

		return target.Put(newKey, data)
	})

	if err != nil {
		http.Error(w, "Failed to store secret", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func GetHandler(w http.ResponseWriter, r *http.Request, KEK []byte) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
		return
	}

	versionStr := r.URL.Query().Get("version")
	var key []byte

	var v uint64

	if versionStr != "" {
		version, err := strconv.ParseUint(versionStr, 10, 64)
		v = version
		if err != nil {
			http.Error(w, "Invalid version parameter", http.StatusBadRequest)
			return
		}
		key = make([]byte, 8)
		binary.BigEndian.PutUint64(key, version)
	}

	var encryptedData []byte
	var encryptedDEK []byte
	var createdAt time.Time

	err := database.DB.View(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return errNotFound
		}

		target := secrets.Bucket([]byte(name))
		if target == nil {
			return errNotFound
		}

		if versionStr == "" {
			cursor := target.Cursor()
			key, _ = cursor.Last()
			if key == nil {
				return errNoVersions
			}

			data := target.Get(key)
			if data == nil {
				return errNoVersions
			}
			var s Secret

			if err := json.Unmarshal(data, &s); err != nil {
				return fmt.Errorf("corrupt record: %w", err)
			}
			if s.Tombstone {
				return errTombstoned
			}

			v = binary.BigEndian.Uint64(key)
		}

		data := target.Get(key)
		if data == nil {
			return errVersionNotFound
		}

		var secret Secret
		if err := json.Unmarshal(data, &secret); err != nil {
			return fmt.Errorf("corrupt record: %w", err)
		}

		encryptedDEK = secret.EncryptedDEK
		encryptedData = secret.EncryptedSecret
		createdAt = secret.CreatedAt
		return nil
	})

	if err != nil {
		switch {
		case errors.Is(err, errNotFound), errors.Is(err, errNoVersions), errors.Is(err, errVersionNotFound):
			http.Error(w, err.Error(), http.StatusNotFound)
		case errors.Is(err, errTombstoned):
			http.Error(w, err.Error(), http.StatusGone)
		default:
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
		return
	}

	AAD := utils.BuildAAD(name, createdAt, v, "data")
	DDEKAAD := utils.BuildAAD(name, createdAt, v, "DEK")

	DDEK, err := utils.DecryptGCM(encryptedDEK, KEK, DDEKAAD)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}

	plainData, err := utils.DecryptGCM(encryptedData, DDEK, AAD)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}

	w.Write(plainData)
}

func DestroyHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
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
			return errNotFound
		}

		target := b.Bucket([]byte(name))
		if target == nil {
			return errNotFound
		}

		if versionStr == "" {
			cursor := target.Cursor()
			key, _ := cursor.Last()
			if key == nil {
				return errNoVersions
			}
			if len(key) != 8 {
				return errBadVersionKey
			}
			version = binary.BigEndian.Uint64(key)
		}

		key := make([]byte, 8)
		binary.BigEndian.PutUint64(key, version)

		if target.Get(key) == nil {
			return errVersionNotFound
		}

		return target.Delete(key)
	})

	if err != nil {
		switch {
		case errors.Is(err, errNotFound), errors.Is(err, errNoVersions), errors.Is(err, errVersionNotFound):
			http.Error(w, err.Error(), http.StatusNotFound)
		default:
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func DeleteHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
		return
	}

	tombstone := Secret{
		Tombstone: true,
		CreatedAt: time.Now(),
	}

	data, err := json.Marshal(tombstone)
	if err != nil {
		http.Error(w, "Failed to serialize tombstone", http.StatusInternalServerError)
		return
	}

	err = database.DB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("Secrets"))
		if b == nil {
			return errNotFound
		}

		target := b.Bucket([]byte(name))
		if target == nil {
			return errNotFound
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
		switch {
		case errors.Is(err, errNotFound):
			http.Error(w, err.Error(), http.StatusNotFound)
		default:
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
