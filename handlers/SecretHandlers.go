package handlers

import (
	database "Heimdall/bbolt_db"
	"Heimdall/utils"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Secret is the value stored under each version key in a secret's bucket.
// KEKVersion records which KEK encrypted the DEK so GetHandler can look it
// up independently of whatever key is currently active.
type Secret struct {
	EncryptedDEK    []byte
	EncryptedSecret []byte
	Tombstone       bool
	CreatedAt       time.Time
	KEKVersion      uint64 // version of the KEK that encrypted EncryptedDEK
}

var (
	errNotFound              = errors.New("secret not found")
	errVersionNotFound       = errors.New("version not found")
	errTombstoned            = errors.New("secret has been deleted")
	errNoVersions            = errors.New("no versions found")
	errBadVersionKey         = errors.New("invalid version key")
	errConcurrentModification = errors.New("secret version or active KEK changed during PUT")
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

func latestVersion(bucket *bolt.Bucket) (uint64, error) {
	if bucket == nil {
		return 0, nil
	}
	key, _ := bucket.Cursor().Last()
	if key == nil {
		return 0, nil
	}
	if len(key) != 8 {
		return 0, errBadVersionKey
	}
	return binary.BigEndian.Uint64(key), nil
}

// makeKEKIndexKey builds a composite index key: [KEK version][secret name][secret version]
func makeKEKIndexKey(kekVersion uint64, name string, secretVersion uint64) []byte {
	key := make([]byte, 8+len(name)+8)
	binary.BigEndian.PutUint64(key[:8], kekVersion)
	copy(key[8:], name)
	binary.BigEndian.PutUint64(key[8+len(name):], secretVersion)
	return key
}

func PutHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Request body exceeds 64 KB limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
		}
		return
	}

	var (
		kekdata        KeyMetaData
		currentVersion uint64
	)

	err = database.DB.View(func(tx *bolt.Tx) error {
		activeKey := tx.Bucket([]byte("ActivePointer"))
		if activeKey == nil {
			return errors.New("ActivePointer bucket does not exist")
		}
		kekmd := activeKey.Get([]byte("EncryptionKey"))
		if kekmd == nil {
			return errors.New("active encryption key metadata not found")
		}
		if err := json.Unmarshal(kekmd, &kekdata); err != nil {
			return fmt.Errorf("decode active KEK metadata: %w", err)
		}
		if len(kekdata.Key) == 0 {
			return errors.New("active KEK is empty")
		}

		secrets := tx.Bucket([]byte("Secrets"))
		var target *bolt.Bucket
		if secrets != nil {
			target = secrets.Bucket([]byte(name))
		}

		var err error
		currentVersion, err = latestVersion(target)
		if err != nil {
			return fmt.Errorf("retrieve latest secret version: %w", err)
		}
		if currentVersion == ^uint64(0) {
			return errors.New("secret version counter exhausted")
		}
		return nil
	})

	if err != nil {
		log.Printf("PutHandler: metadata retrieval failed for %q: %v", name, err)
		http.Error(w, "Failed to retrieve secret metadata", http.StatusInternalServerError)
		return
	}

	version := currentVersion + 1
	currTime := time.Now()
	plainDEK := utils.GenerateRandom(32)

	dekAAD := utils.BuildAAD(name, currTime, version, "DEK")
	encryptedDEK, err := utils.EncryptGCM(plainDEK, kekdata.Key, dekAAD)
	if err != nil {
		log.Printf("PutHandler: DEK encryption failed for %q: %v", name, err)
		http.Error(w, "Failed to encrypt secret", http.StatusInternalServerError)
		return
	}

	dataAAD := utils.BuildAAD(name, currTime, version, "data")
	encryptedSecret, err := utils.EncryptGCM(body, plainDEK, dataAAD)
	if err != nil {
		log.Printf("PutHandler: secret encryption failed for %q: %v", name, err)
		http.Error(w, "Failed to encrypt secret", http.StatusInternalServerError)
		return
	}

	secret := Secret{
		EncryptedDEK:    encryptedDEK,
		EncryptedSecret: encryptedSecret,
		Tombstone:       false,
		CreatedAt:       currTime,
		KEKVersion:      kekdata.Ver,
	}

	data, err := json.Marshal(secret)
	if err != nil {
		log.Printf("PutHandler: secret serialization failed for %q: %v", name, err)
		http.Error(w, "Failed to store secret", http.StatusInternalServerError)
		return
	}

	err = database.DB.Update(func(tx *bolt.Tx) error {
		secrets, err := tx.CreateBucketIfNotExists([]byte("Secrets"))
		if err != nil {
			return fmt.Errorf("create Secrets bucket: %w", err)
		}
		target, err := secrets.CreateBucketIfNotExists([]byte(name))
		if err != nil {
			return fmt.Errorf("create secret bucket %q: %w", name, err)
		}

		latest, err := latestVersion(target)
		if err != nil {
			return fmt.Errorf("check latest secret version: %w", err)
		}
		if latest != currentVersion {
			return errConcurrentModification
		}

		activeKey := tx.Bucket([]byte("ActivePointer"))
		if activeKey == nil {
			return errors.New("ActivePointer bucket missing during commit")
		}
		kekmd := activeKey.Get([]byte("EncryptionKey"))
		if kekmd == nil {
			return errors.New("active KEK metadata missing during commit")
		}
		var currentKEK KeyMetaData
		if err := json.Unmarshal(kekmd, &currentKEK); err != nil {
			return fmt.Errorf("decode active KEK during commit: %w", err)
		}
		if currentKEK.Ver != kekdata.Ver {
			return errConcurrentModification
		}

		newKey := make([]byte, 8)
		binary.BigEndian.PutUint64(newKey, version)
		if err := target.Put(newKey, data); err != nil {
			return fmt.Errorf("write secret version: %w", err)
		}

		index, err := tx.CreateBucketIfNotExists([]byte("KeyDataVersions"))
		if err != nil {
			return fmt.Errorf("create KeyDataVersions bucket: %w", err)
		}
		indexKey := makeKEKIndexKey(kekdata.Ver, name, version)
		desc := KeyVersion{SecretName: name, SecretVersion: version}
		descData, err := json.Marshal(desc)
		if err != nil {
			return fmt.Errorf("serialize version index: %w", err)
		}
		if err := index.Put(indexKey, descData); err != nil {
			return fmt.Errorf("write version index: %w", err)
		}
		return nil
	})

	if err != nil {
		log.Printf("PutHandler: commit failed for %q: %v", name, err)
		if errors.Is(err, errConcurrentModification) {
			http.Error(w, "Secret or encryption key changed; retry request", http.StatusConflict)
			return
		}
		http.Error(w, "Failed to store secret", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func GetHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if msg, status := validateName(name); msg != "" {
		http.Error(w, msg, status)
		return
	}

	versionStr := r.URL.Query().Get("version")
	var key []byte
	var v uint64

	if versionStr != "" {
		parsed, err := strconv.ParseUint(versionStr, 10, 64)
		if err != nil {
			http.Error(w, "Invalid version parameter", http.StatusBadRequest)
			return
		}
		v = parsed
		key = make([]byte, 8)
		binary.BigEndian.PutUint64(key, v)
	}

	var (
		encryptedData []byte
		encryptedDEK  []byte
		createdAt     time.Time
		kekVersion    uint64
	)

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
		kekVersion = secret.KEKVersion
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

	// Look up the KEK by the version number stored in this secret record.
	var kekBytes []byte
	err = database.DB.View(func(tx *bolt.Tx) error {
		kekBucket := tx.Bucket([]byte("KEK"))
		if kekBucket == nil {
			return errors.New("KEK bucket not found")
		}
		vk := make([]byte, 8)
		binary.BigEndian.PutUint64(vk, kekVersion)
		kekmd := kekBucket.Get(vk)
		if kekmd == nil {
			return fmt.Errorf("KEK version %d not found", kekVersion)
		}
		var meta KeyMetaData
		if err := json.Unmarshal(kekmd, &meta); err != nil {
			return fmt.Errorf("decode KEK metadata: %w", err)
		}
		if len(meta.Key) == 0 {
			return fmt.Errorf("KEK version %d has empty key", kekVersion)
		}
		kekBytes = meta.Key
		return nil
	})

	if err != nil {
		log.Printf("GetHandler: KEK lookup failed for %q v%d: %v", name, kekVersion, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	dekAAD := utils.BuildAAD(name, createdAt, v, "DEK")
	plainDEK, err := utils.DecryptGCM(encryptedDEK, kekBytes, dekAAD)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}

	dataAAD := utils.BuildAAD(name, createdAt, v, "data")
	plainData, err := utils.DecryptGCM(encryptedData, plainDEK, dataAAD)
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
