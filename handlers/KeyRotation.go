package handlers

import (
	database "Heimdall/bbolt_db"
	"context"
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
	SecretName    string
	SecretVersion uint64
}

type KeyVersion2 struct { // I will merge this with the first later, current design requires this
	SecretName    string
	SecretVersion uint64
	KEKVersion    uint64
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

type Batch struct {
	Versions []KeyVersion2
}

// Usage of this function: It can be called by the Add key function, or simply, we can wait for it to be updated into the database
// If success is received hitherto, then all the previous instances of this go-routine must be stopped which cascades to the sweep routine
// and a new go routine for the new key is started

func ProduceBatches(ctx context.Context, keyNumber uint64, batches chan<- Batch, done chan<- struct{}) error { // arguments are recent key number and a universal context which i will use
	var batch Batch
	defer close(batches)
	defer close(done)

	err := database.DB.View(func(tx *bbolt.Tx) error {
		index := tx.Bucket([]byte("KeyDataVersions"))

		if index == nil {
			return fmt.Errorf("No existing records")
		}

		c := index.Cursor()
		boundary := makeKEKIndexKey(keyNumber, "", 0)

		key, value := c.Seek(boundary)

		if key == nil {
			key, value = c.Last()
		} else {
			key, value = c.Prev()
		}

		for ; key != nil; key, value = c.Prev() {
			if err := ctx.Err(); err != nil {
				return err
			}

			var entry KeyVersion2

			if err := json.Unmarshal(value, &entry); err != nil {
				return err
			}

			entry.KEKVersion = binary.BigEndian.Uint64(key[:8])

			batch.Versions = append(batch.Versions, entry)

			if len(batch.Versions) >= 100 {
				select {
				case batches <- batch:
					batch = Batch{}
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		done <- struct{}{}

		return nil
	})
	return err
} // I have not considered leftovers, as I will be using lazy updates, a little easier code and process is done

// Now for sweep, it will be receiving the data from the channel
// Introducing KEK and version as parameters temporarily, or will figure it out

func Sweep(batches <-chan Batch, ctx context.Context, done <-chan struct{}, KEK []byte, version uint64) error {
	err := database.DB.Batch(func(tx *bbolt.Tx) error {
		

		return nil
	})
	return err
}
