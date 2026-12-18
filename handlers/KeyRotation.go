package handlers

import (
	database "Heimdall/bbolt_db"
	"encoding/binary"
	"encoding/json"
	"time"

	"go.etcd.io/bbolt"
)

type KeyMetaData struct {
	createdAt time.Time
	inUse     uint64
	key       []byte
	tombstone bool
} // key version can be stored as a key

func AddKey(KEK []byte) error {
	err := database.DB.Update(func(tx *bbolt.Tx) error {
		k, err := tx.CreateBucketIfNotExists([]byte("KEK"))

		if err != nil {
			return err
		}

		cursor := k.Cursor()
		ver, _ := cursor.Last()
		nver := binary.BigEndian.Uint64(ver)

		nver++

		newKey := make([]byte, 8)
		binary.BigEndian.PutUint64(newKey, nver)

		newKeyMetadata := KeyMetaData{
			createdAt: time.Now(),
			inUse:     0,
			key:       KEK,
			tombstone: false,
		}

		newKeyMetadataByte, err := json.Marshal(newKeyMetadata)

		if err != nil {
			return nil
		}

		return k.Put(newKey, newKeyMetadataByte)
	})

	if err != nil {
		return err
	}
	return nil
}
