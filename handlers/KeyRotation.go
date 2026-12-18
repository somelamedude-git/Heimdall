package handlers

import (
	database "Heimdall/bbolt_db"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"go.etcd.io/bbolt"
)

type KeyMetaData struct {
	CreatedAt time.Time
	InUse     uint64
	Key       []byte
	Tombstone bool
	Ver       uint64
}

type KeyVersion struct {
	secret_name    string
	secret_version uint64
}

func AddKey(KEK []byte) error {
	if len(KEK) == 0 {
		return errors.New("KEK cannot be empty")
	}

	return database.DB.Update(func(tx *bbolt.Tx) error {
		kekBucket, err := tx.CreateBucketIfNotExists([]byte("KEK"))
		if err != nil {
			return fmt.Errorf("create KEK bucket: %w", err)
		}

		cursor := kekBucket.Cursor()
		lastKey, _ := cursor.Last()

		var nextVersion uint64

		if lastKey != nil {
			if len(lastKey) != 8 {
				return errors.New("invalid KEK version key")
			}

			currentVersion := binary.BigEndian.Uint64(lastKey)

			if currentVersion == math.MaxUint64 {
				return errors.New("KEK version overflow")
			}

			nextVersion = currentVersion + 1
		} else {
			nextVersion = 1
		}

		versionKey := make([]byte, 8)
		binary.BigEndian.PutUint64(versionKey, nextVersion)

		metadata := KeyMetaData{
			CreatedAt: time.Now().UTC(),
			InUse:     0,
			Key:       append([]byte(nil), KEK...),
			Tombstone: false,
			Ver:       nextVersion,
		}

		metadataBytes, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("marshal KEK metadata: %w", err)
		}

		if err := kekBucket.Put(versionKey, metadataBytes); err != nil {
			return fmt.Errorf("store KEK: %w", err)
		}

		activeBucket, err := tx.CreateBucketIfNotExists(
			[]byte("ActivePointer"),
		)
		if err != nil {
			return fmt.Errorf("create active pointer bucket: %w", err)
		}

		if err := activeBucket.Put(
			[]byte("EncryptionKey"),
			metadataBytes,
		); err != nil {
			return fmt.Errorf("update active pointer: %w", err)
		}

		return nil
	})
}
