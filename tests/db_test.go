package tests

import (
	"os"
	"testing"

	database "Heimdall/bbolt_db"

	bolt "go.etcd.io/bbolt"
)

// TestDB_CloseStopsWrites verifies that after Close(), write transactions are
// rejected — confirming the DB is actually shut down and not still accepting ops.
func TestDB_CloseStopsWrites(t *testing.T) {
	f, err := os.CreateTemp("", "heimdall-close-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	db, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	database.DB = db

	// Confirm it works before close.
	err = database.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("test"))
		return err
	})
	if err != nil {
		t.Fatalf("write before close failed unexpectedly: %v", err)
	}

	// Close the DB.
	if err := database.DB.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	// Any operation on a closed DB must return an error.
	err = database.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("test"))
		return err
	})
	if err == nil {
		t.Fatal("expected error after Close(), got nil — DB may still be open")
	}
}

// TestDB_CloseStopsReads verifies that read transactions also fail after Close().
func TestDB_CloseStopsReads(t *testing.T) {
	f, err := os.CreateTemp("", "heimdall-close-read-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	db, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	database.DB = db
	database.DB.Close()

	err = database.DB.View(func(tx *bolt.Tx) error {
		_ = tx.Bucket([]byte("test"))
		return nil
	})
	if err == nil {
		t.Fatal("expected error on View() after Close(), got nil")
	}
}

// TestDB_CloseTwiceIsHandled verifies that calling Close() a second time does
// not panic — it should return an error gracefully.
func TestDB_CloseTwiceIsHandled(t *testing.T) {
	f, err := os.CreateTemp("", "heimdall-close-twice-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	db, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	database.DB = db

	if err := database.DB.Close(); err != nil {
		t.Fatalf("first close failed: %v", err)
	}

	// Second close must not panic — bbolt returns an error here.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("second Close() panicked: %v", r)
		}
	}()
	database.DB.Close() // error is acceptable, panic is not
}

// TestDB_InitDB_OpensUsableDatabase verifies that InitDB() leaves DB in a
// working state — i.e. the defer db.Close() bug is not present.
func TestDB_InitDB_OpensUsableDatabase(t *testing.T) {
	// InitDB() hardcodes "my.db" so we run it and clean up afterwards.
	database.InitDB()
	defer func() {
		if database.DB != nil {
			database.DB.Close()
		}
		os.Remove("my.db")
	}()

	if database.DB == nil {
		t.Fatal("DB is nil after InitDB()")
	}

	// A write immediately after InitDB() must succeed.
	// If the old defer db.Close() bug existed, this would fail.
	err := database.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("init-test"))
		return err
	})
	if err != nil {
		t.Fatalf("write after InitDB() failed — possible premature close: %v", err)
	}
}
