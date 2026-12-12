package database

import (
	"log"

	bolt "go.etcd.io/bbolt"
)

var DB *bolt.DB

func InitDB() {
	db, err := bolt.Open("my.db", 0600, nil)
	if err != nil {
		log.Fatal(err)
	}
	DB = db

	defer db.Close()
}
