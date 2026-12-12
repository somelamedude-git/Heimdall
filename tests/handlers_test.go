package tests

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	database "Heimdall/bbolt_db"
	"Heimdall/handlers"

	bolt "go.etcd.io/bbolt"
)

// kek is a valid 32-byte Key-Encryption Key for tests.
var kek = []byte("12345678901234567890123456789012")

// setupDB opens a fresh bbolt database in a temp file and assigns it to
// database.DB. The returned cleanup function closes the DB and removes the file.
func setupDB(t *testing.T) func() {
	t.Helper()
	f, err := os.CreateTemp("", "heimdall-test-*.db")
	if err != nil {
		t.Fatalf("create temp db file: %v", err)
	}
	f.Close()

	db, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open bolt db: %v", err)
	}
	database.DB = db

	return func() {
		db.Close()
		os.Remove(f.Name())
	}
}

// makeRouter mirrors how server.go wires handlers — KEK is injected per request.
func makeRouter(k []byte) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", func(w http.ResponseWriter, r *http.Request) {
		handlers.PutHandler(w, r, k)
	})
	mux.HandleFunc("GET /get/{name}", func(w http.ResponseWriter, r *http.Request) {
		handlers.GetHandler(w, r, k)
	})
	return mux
}

// --- PutHandler ---

func TestPutHandler_StoresSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	req := httptest.NewRequest(http.MethodPost, "/put/mykey", bytes.NewBufferString("my-secret-value"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — body: %s", w.Code, w.Body.String())
	}
}

func TestPutHandler_OverwritesExistingSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put := func(value string) {
		req := httptest.NewRequest(http.MethodPost, "/put/key1", bytes.NewBufferString(value))
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}
	put("first-value")
	put("second-value")

	req := httptest.NewRequest(http.MethodGet, "/get/key1", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	got, _ := io.ReadAll(w.Body)
	if string(got) != "second-value" {
		t.Fatalf("expected %q, got %q", "second-value", string(got))
	}
}

func TestPutHandler_EmptyBody(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	req := httptest.NewRequest(http.MethodPost, "/put/emptykey", bytes.NewBufferString(""))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for empty body, got %d", w.Code)
	}
}

func TestPutHandler_BadKEK_Returns500(t *testing.T) {
	defer setupDB(t)()
	// 8-byte key is not a valid AES key — DEK encryption must fail.
	mux := makeRouter([]byte("shortkey"))

	req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for bad KEK, got %d", w.Code)
	}
}

// --- GetHandler ---

func TestGetHandler_ReturnsStoredSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	secret := "super-secret-password"
	req := httptest.NewRequest(http.MethodPost, "/put/pw", bytes.NewBufferString(secret))
	mux.ServeHTTP(httptest.NewRecorder(), req)

	req = httptest.NewRequest(http.MethodGet, "/get/pw", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d — body: %s", w.Code, w.Body.String())
	}
	got, _ := io.ReadAll(w.Body)
	if string(got) != secret {
		t.Fatalf("expected %q, got %q", secret, string(got))
	}
}

func TestGetHandler_NotFound_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	req := httptest.NewRequest(http.MethodGet, "/get/nonexistent", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing key, got %d — body: %s", w.Code, w.Body.String())
	}
}

func TestGetHandler_MultipleSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	secrets := map[string]string{
		"alpha": "value-alpha",
		"beta":  "value-beta",
		"gamma": "value-gamma",
	}
	for name, val := range secrets {
		req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewBufferString(val))
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}

	for name, want := range secrets {
		req := httptest.NewRequest(http.MethodGet, "/get/"+name, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		got, _ := io.ReadAll(w.Body)
		if string(got) != want {
			t.Errorf("key %q: expected %q, got %q", name, want, string(got))
		}
	}
}

func TestGetHandler_WrongKEK_Returns500(t *testing.T) {
	defer setupDB(t)()

	// Store with the correct KEK.
	putMux := makeRouter(kek)
	req := httptest.NewRequest(http.MethodPost, "/put/secret", bytes.NewBufferString("value"))
	putMux.ServeHTTP(httptest.NewRecorder(), req)

	// Retrieve with a different KEK — DEK decryption must fail.
	getMux := makeRouter([]byte("99999999999999999999999999999999"))
	req = httptest.NewRequest(http.MethodGet, "/get/secret", nil)
	w := httptest.NewRecorder()
	getMux.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when decrypting with wrong KEK, got %d", w.Code)
	}
}

// --- Concurrency ---

func TestStore_ConcurrentPutGet(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// Seed a value first.
	req := httptest.NewRequest(http.MethodPost, "/put/concurrent", bytes.NewBufferString("initial"))
	mux.ServeHTTP(httptest.NewRecorder(), req)

	done := make(chan struct{})
	for i := 0; i < 20; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			req := httptest.NewRequest(http.MethodGet, "/get/concurrent", nil)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("concurrent GET: expected 200, got %d", w.Code)
			}
		}()
	}
	for i := 0; i < 20; i++ {
		<-done
	}
}

// --- Persistence ---

func TestPutHandler_PersistsAcrossDBReopen(t *testing.T) {
	// Open a temp DB, store a secret, close it, reopen it, and verify the
	// secret is still there — confirming bbolt persistence works end-to-end.
	f, err := os.CreateTemp("", "heimdall-persist-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	// Write
	db1, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	database.DB = db1
	mux := makeRouter(kek)
	req := httptest.NewRequest(http.MethodPost, "/put/persist-key", bytes.NewBufferString("persist-value"))
	mux.ServeHTTP(httptest.NewRecorder(), req)
	db1.Close()

	// Reopen and read
	db2, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	database.DB = db2
	defer db2.Close()

	mux2 := makeRouter(kek)
	req = httptest.NewRequest(http.MethodGet, "/get/persist-key", nil)
	w := httptest.NewRecorder()
	mux2.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d — body: %s", w.Code, w.Body.String())
	}
	got, _ := io.ReadAll(w.Body)
	if string(got) != "persist-value" {
		t.Fatalf("expected %q after reopen, got %q", "persist-value", string(got))
	}
}
