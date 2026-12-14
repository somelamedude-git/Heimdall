package database

import (
	"log"
	"time"

	bolt "go.etcd.io/bbolt"
)

var DB *bolt.DB

func InitDB() {
	db, err := bolt.Open("my.db", 0600, &bolt.Options{
		Timeout: 1 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	DB = db
}
