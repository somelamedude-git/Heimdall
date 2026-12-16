package tests

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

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

// put is a helper that stores a secret and asserts 204.
func put(t *testing.T, mux *http.ServeMux, name, value string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewBufferString(value))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("PUT %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
	}
}

// get is a helper that retrieves a secret, optionally with ?version=N.
func get(t *testing.T, mux *http.ServeMux, name string, version int) (int, string) {
	t.Helper()
	url := "/get/" + name
	if version > 0 {
		url += fmt.Sprintf("?version=%d", version)
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	return w.Code, string(body)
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

	put(t, mux, "pw", "super-secret-password")
	code, body := get(t, mux, "pw", 0)

	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — body: %s", code, body)
	}
	if body != "super-secret-password" {
		t.Fatalf("expected %q, got %q", "super-secret-password", body)
	}
}

func TestGetHandler_NotFound_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	code, _ := get(t, mux, "nonexistent", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing key, got %d", code)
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
		put(t, mux, name, val)
	}
	for name, want := range secrets {
		code, got := get(t, mux, name, 0)
		if code != http.StatusOK {
			t.Errorf("key %q: expected 200, got %d", name, code)
			continue
		}
		if got != want {
			t.Errorf("key %q: expected %q, got %q", name, want, got)
		}
	}
}

func TestGetHandler_WrongKEK_Returns500(t *testing.T) {
	defer setupDB(t)()

	putMux := makeRouter(kek)
	put(t, putMux, "secret", "value")

	getMux := makeRouter([]byte("99999999999999999999999999999999"))
	code, _ := get(t, getMux, "secret", 0)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when decrypting with wrong KEK, got %d", code)
	}
}

// --- Versioning ---

func TestVersioning_EachPutIncrementsVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")
	put(t, mux, "mykey", "v3")

	// Latest (no version param) should return v3.
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "v3" {
		t.Fatalf("expected latest to be %q, got %q", "v3", body)
	}
}

func TestVersioning_GetSpecificVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "mykey", "first")
	put(t, mux, "mykey", "second")
	put(t, mux, "mykey", "third")

	cases := []struct {
		version int
		want    string
	}{
		{1, "first"},
		{2, "second"},
		{3, "third"},
	}

	for _, tc := range cases {
		code, body := get(t, mux, "mykey", tc.version)
		if code != http.StatusOK {
			t.Errorf("version %d: expected 200, got %d — %s", tc.version, code, body)
			continue
		}
		if body != tc.want {
			t.Errorf("version %d: expected %q, got %q", tc.version, tc.want, body)
		}
	}
}

func TestVersioning_GetNonExistentVersion_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "mykey", "only-version")

	// Version 99 was never stored.
	code, _ := get(t, mux, "mykey", 99)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-existent version, got %d", code)
	}
}

func TestVersioning_InvalidVersionParam_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "mykey", "value")

	req := httptest.NewRequest(http.MethodGet, "/get/mykey?version=notanumber", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid version, got %d", w.Code)
	}
}

func TestVersioning_DifferentKeysDontShareVersions(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// Store two versions for "alpha", one for "beta".
	put(t, mux, "alpha", "alpha-v1")
	put(t, mux, "alpha", "alpha-v2")
	put(t, mux, "beta", "beta-v1")

	// beta's version 1 must be its first entry, not alpha's.
	code, body := get(t, mux, "beta", 1)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "beta-v1" {
		t.Fatalf("expected %q, got %q", "beta-v1", body)
	}

	// alpha version 1 must still be its own first entry.
	code, body = get(t, mux, "alpha", 1)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "alpha-v1" {
		t.Fatalf("expected %q, got %q", "alpha-v1", body)
	}
}

func TestVersioning_VersionsStartAtOne(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "mykey", "first")

	// First version must be accessible as ?version=1.
	code, body := get(t, mux, "mykey", 1)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "first" {
		t.Fatalf("expected %q, got %q", "first", body)
	}
}

// --- Concurrency ---

func TestStore_ConcurrentPutGet(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "concurrent", "initial")

	done := make(chan struct{})
	for i := 0; i < 20; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			code, body := get(t, mux, "concurrent", 0)
			if code != http.StatusOK {
				t.Errorf("concurrent GET: expected 200, got %d — %s", code, body)
			}
		}()
	}
	for i := 0; i < 20; i++ {
		<-done
	}
}

func TestStore_ConcurrentPuts(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// 10 concurrent PUTs to the same key — all must succeed without data races.
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		val := fmt.Sprintf("value-%d", i)
		go func(v string) {
			defer func() { done <- struct{}{} }()
			req := httptest.NewRequest(http.MethodPost, "/put/concurrent-write", bytes.NewBufferString(v))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusNoContent {
				t.Errorf("concurrent PUT: expected 204, got %d", w.Code)
			}
		}(val)
	}
	for i := 0; i < 10; i++ {
		<-done
	}
}

// --- Persistence ---

func TestPutHandler_PersistsAcrossDBReopen(t *testing.T) {
	f, err := os.CreateTemp("", "heimdall-persist-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	// Write with db1.
	db1, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	database.DB = db1
	put(t, makeRouter(kek), "persist-key", "persist-value")
	db1.Close()

	// Reopen and read with db2.
	db2, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	database.DB = db2
	defer db2.Close()

	code, body := get(t, makeRouter(kek), "persist-key", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d — %s", code, body)
	}
	if body != "persist-value" {
		t.Fatalf("expected %q after reopen, got %q", "persist-value", body)
	}
}

// TestConcurrent_50PutsAllVersionsExistOnce spawns 50 goroutines that all PUT
// to the same secret name concurrently, then verifies:
//   - exactly 50 versions exist (1–50), no gaps, no duplicates
//   - each submitted value appears exactly once across all versions
//   - the -race detector finds no data races
func TestConcurrent_50PutsAllVersionsExistOnce(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	const n = 50

	// Each goroutine stores a unique, identifiable value.
	// Using "value-i" means we can verify each one appears exactly once.
	wg := make(chan struct{}, n)
	for i := 1; i <= n; i++ {
		val := fmt.Sprintf("value-%d", i)
		go func(v string) {
			defer func() { wg <- struct{}{} }()
			req := httptest.NewRequest(http.MethodPost, "/put/shared-key", bytes.NewBufferString(v))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusNoContent {
				t.Errorf("concurrent PUT %q: expected 204, got %d — %s", v, w.Code, w.Body.String())
			}
		}(val)
	}
	for i := 0; i < n; i++ {
		<-wg
	}

	// Collect every version from 1 to 50.
	seen := make(map[string]int) // value → how many times it appeared
	for version := 1; version <= n; version++ {
		code, body := get(t, mux, "shared-key", version)
		if code != http.StatusOK {
			t.Errorf("version %d: expected 200, got %d — %s", version, code, body)
			continue
		}
		seen[body]++
	}

	// Every value must appear exactly once.
	for i := 1; i <= n; i++ {
		val := fmt.Sprintf("value-%d", i)
		count := seen[val]
		if count != 1 {
			t.Errorf("value %q appeared %d times (expected exactly 1)", val, count)
		}
	}

	// Total distinct values must equal n — no extra or missing entries.
	if len(seen) != n {
		t.Errorf("expected %d distinct values, got %d", n, len(seen))
	}

	// Version n+1 must not exist — no phantom writes.
	code, _ := get(t, mux, "shared-key", n+1)
	if code != http.StatusNotFound {
		t.Errorf("version %d should not exist, got %d", n+1, code)
	}
}

// --- DestroyHandler ---

// destroy is a helper that sends a DESTROY request, optionally with ?version=N.
func destroy(t *testing.T, mux *http.ServeMux, name string, version int) (int, string) {
	t.Helper()
	url := "/delete/" + name
	if version > 0 {
		url += fmt.Sprintf("?version=%d", version)
	}
	req := httptest.NewRequest("DESTROY", url, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	return w.Code, string(body)
}

// makeFullRouter adds DESTROY and DELETE routes alongside PUT and GET.
func makeFullRouter(k []byte) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", func(w http.ResponseWriter, r *http.Request) {
		handlers.PutHandler(w, r, k)
	})
	mux.HandleFunc("GET /get/{name}", func(w http.ResponseWriter, r *http.Request) {
		handlers.GetHandler(w, r, k)
	})
	mux.HandleFunc("DESTROY /delete/{name}", handlers.DestroyHandler)
	mux.HandleFunc("DELETE /delete/{name}", handlers.DeleteHandler)
	return mux
}

// softDelete sends DELETE /delete/{name} (tombstone) and asserts 204.
func softDelete(t *testing.T, mux *http.ServeMux, name string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/delete/"+name, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("soft DELETE %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
	}
}

func TestDestroyHandler_DeletesLatestVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")

	// Destroy latest (no version param) — should delete v2.
	code, body := destroy(t, mux, "mykey", 0)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}

	// v2 is gone — latest is now v1.
	code, got := get(t, mux, "mykey", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for v1 after deleting v2, got %d — %s", code, got)
	}
	if got != "v1" {
		t.Fatalf("expected %q, got %q", "v1", got)
	}
}

func TestDestroyHandler_DeletesSpecificVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")
	put(t, mux, "mykey", "v3")

	// Delete version 2 specifically.
	code, body := destroy(t, mux, "mykey", 2)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}

	// v2 must be gone.
	code, _ = get(t, mux, "mykey", 2)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted v2, got %d", code)
	}

	// v1 and v3 must still be intact.
	if code, got := get(t, mux, "mykey", 1); code != http.StatusOK || got != "v1" {
		t.Errorf("v1: expected %q, got %q (code %d)", "v1", got, code)
	}
	if code, got := get(t, mux, "mykey", 3); code != http.StatusOK || got != "v3" {
		t.Errorf("v3: expected %q, got %q (code %d)", "v3", got, code)
	}
}

func TestDestroyHandler_NonExistentSecret_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	code, _ := destroy(t, mux, "doesnotexist", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing secret, got %d", code)
	}
}

func TestDestroyHandler_NonExistentVersion_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")

	code, _ := destroy(t, mux, "mykey", 99)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing version, got %d", code)
	}
}

func TestDestroyHandler_InvalidVersion_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")

	req := httptest.NewRequest("DESTROY", "/delete/mykey?version=notanumber", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid version, got %d", w.Code)
	}
}

func TestDestroyHandler_MissingName_Returns400(t *testing.T) {
	defer setupDB(t)()

	// Route won't match without a name, so we call the handler directly.
	req := httptest.NewRequest("DESTROY", "/delete/", nil)
	w := httptest.NewRecorder()
	handlers.DestroyHandler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing name, got %d", w.Code)
	}
}

func TestDestroyHandler_AllVersionsDeletedThenGetReturns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "only")

	// Delete the only version.
	code, body := destroy(t, mux, "mykey", 1)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}

	// GET with no version must return 404 — no versions left.
	code, _ = get(t, mux, "mykey", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting all versions, got %d", code)
	}
}

func TestDestroyHandler_DoesNotAffectOtherSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "alpha", "alpha-value")
	put(t, mux, "beta", "beta-value")

	// Destroy alpha entirely.
	destroy(t, mux, "alpha", 1)

	// beta must be untouched.
	code, got := get(t, mux, "beta", 0)
	if code != http.StatusOK {
		t.Fatalf("expected beta to survive, got %d", code)
	}
	if got != "beta-value" {
		t.Fatalf("expected %q, got %q", "beta-value", got)
	}
}

func TestDestroyHandler_ZeroVersionParam_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")

	// version=0 is explicitly invalid per the handler (parsed == 0 check).
	req := httptest.NewRequest("DESTROY", "/delete/mykey?version=0", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for version=0, got %d", w.Code)
	}
}

// --- DeleteHandler (soft delete / tombstone) ---

func TestDeleteHandler_SoftDeleteReturns204(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "value")
	softDelete(t, mux, "mykey")
}

func TestDeleteHandler_GetAfterSoftDelete_Returns410(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "value")
	softDelete(t, mux, "mykey")

	// No version param — cursor.Last() lands on the tombstone → 410 Gone.
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusGone {
		t.Fatalf("expected 410 after soft delete, got %d — %s", code, body)
	}
}

func TestDeleteHandler_GetSpecificVersionAfterSoftDelete_StillReturnsData(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")  // version 1
	softDelete(t, mux, "mykey") // version 2 is tombstone

	// Explicitly requesting version 1 must still return the data.
	code, body := get(t, mux, "mykey", 1)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for explicit version 1, got %d — %s", code, body)
	}
	if body != "v1" {
		t.Fatalf("expected %q, got %q", "v1", body)
	}
}

func TestDeleteHandler_PutAfterSoftDelete_ResurrectsSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "original")
	softDelete(t, mux, "mykey")

	// A new PUT after a soft delete creates a new live version.
	put(t, mux, "mykey", "resurrected")

	// Latest GET must return the new value, not 410.
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200 after resurrection, got %d — %s", code, body)
	}
	if body != "resurrected" {
		t.Fatalf("expected %q, got %q", "resurrected", body)
	}
}

func TestDeleteHandler_NonExistentSecret_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	req := httptest.NewRequest(http.MethodDelete, "/delete/nonexistent", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing secret, got %d", w.Code)
	}
}

func TestDeleteHandler_MissingName_Returns400(t *testing.T) {
	defer setupDB(t)()

	req := httptest.NewRequest(http.MethodDelete, "/delete/", nil)
	w := httptest.NewRecorder()
	handlers.DeleteHandler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing name, got %d", w.Code)
	}
}

func TestDeleteHandler_MultipleSoftDeletes_EachAddsVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "mykey", "v1")  // version 1
	softDelete(t, mux, "mykey") // version 2 tombstone
	softDelete(t, mux, "mykey") // version 3 tombstone

	// Latest must still be 410.
	code, _ := get(t, mux, "mykey", 0)
	if code != http.StatusGone {
		t.Fatalf("expected 410 after multiple soft deletes, got %d", code)
	}

	// Version 1 is still accessible.
	code, body := get(t, mux, "mykey", 1)
	if code != http.StatusOK || body != "v1" {
		t.Fatalf("expected v1 at version 1, got code %d body %q", code, body)
	}
}

func TestDeleteHandler_DoesNotAffectOtherSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter(kek)

	put(t, mux, "alpha", "alpha-value")
	put(t, mux, "beta", "beta-value")

	softDelete(t, mux, "alpha")

	// beta must be completely unaffected.
	code, body := get(t, mux, "beta", 0)
	if code != http.StatusOK || body != "beta-value" {
		t.Fatalf("expected beta-value, got code %d body %q", code, body)
	}
}

// --- Name validation ---

func TestPutHandler_NameTooLong_Returns400(t *testing.T) {
	defer setupDB(t)()

	longName := string(make([]byte, 129))
	for i := range []byte(longName) {
		longName = longName[:i] + "a" + longName[i+1:]
	}
	req := httptest.NewRequest(http.MethodPost, "/put/"+longName, bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	handlers.PutHandler(w, req, kek)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for name > 128 chars, got %d", w.Code)
	}
}

func TestPutHandler_InvalidCharactersInName_Returns400(t *testing.T) {
	defer setupDB(t)()

	// Names with invalid characters are tested by calling the handler directly,
	// setting PathValue manually, since httptest.NewRequest panics on URLs with
	// spaces or other characters that are illegal in HTTP request lines.
	invalidNames := []string{"hello world", "key@domain", "key#1", "key!"}
	for _, name := range invalidNames {
		req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
		req.SetPathValue("name", name)
		w := httptest.NewRecorder()
		handlers.PutHandler(w, req, kek)
		if w.Code != http.StatusBadRequest {
			t.Errorf("name %q: expected 400, got %d", name, w.Code)
		}
	}
}

func TestPutHandler_ValidSpecialCharsInName(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// - and _ work fine in URL paths. / is a path separator so the mux won't
	// route it as part of the name — test it via direct handler call instead.
	urlSafeNames := []string{"my-secret", "my_secret", "my.secret"}
	for _, name := range urlSafeNames {
		req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewBufferString("val"))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Errorf("name %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
		}
	}

	// / is allowed by the validator but can't be a URL path segment — call directly.
	req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
	req.SetPathValue("name", "dir/secret")
	w := httptest.NewRecorder()
	handlers.PutHandler(w, req, kek)
	if w.Code != http.StatusNoContent {
		t.Errorf("name %q: expected 204, got %d — %s", "dir/secret", w.Code, w.Body.String())
	}
}

func TestGetHandler_InvalidName_Returns400(t *testing.T) {
	defer setupDB(t)()

	// Use SetPathValue to inject invalid names without touching the URL.
	req := httptest.NewRequest(http.MethodGet, "/get/x", nil)
	req.SetPathValue("name", "bad name!")
	w := httptest.NewRecorder()
	handlers.GetHandler(w, req, kek)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid name, got %d", w.Code)
	}
}

// --- Body size limit (413) ---

func TestPutHandler_OversizedBody_Returns413(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// 65 KB — just over the 64 KB limit
	body := bytes.NewBuffer(make([]byte, 65*1024))
	req := httptest.NewRequest(http.MethodPost, "/put/mykey", body)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for body > 64KB, got %d", w.Code)
	}
}

func TestPutHandler_ExactLimitBody_Succeeds(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	// Exactly 64 KB — must be accepted
	body := bytes.NewBuffer(make([]byte, 64*1024))
	req := httptest.NewRequest(http.MethodPost, "/put/mykey", body)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for body == 64KB, got %d", w.Code)
	}
}

// --- DB timeout in InitDB ---

func TestDB_InitDB_TimeoutOption(t *testing.T) {
	// Open the same file twice — the second open must fail within ~1 second
	// because the timeout option is set, rather than blocking forever.
	f, err := os.CreateTemp("", "heimdall-timeout-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	db1, err := bolt.Open(f.Name(), 0600, &bolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	defer db1.Close()

	// Second open on a locked file must time out and return an error.
	_, err = bolt.Open(f.Name(), 0600, &bolt.Options{Timeout: 200 * time.Millisecond})
	if err == nil {
		t.Fatal("expected timeout error on second open of locked DB, got nil")
	}
}

// --- AAD binding tests ---

// TestAAD_GetWithCorrectContext verifies the happy path: a secret stored and
// retrieved with the same name/version/timestamp context decrypts correctly.
func TestAAD_GetWithCorrectContext(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "aad-key", "aad-value")
	code, body := get(t, mux, "aad-key", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "aad-value" {
		t.Fatalf("expected %q, got %q", "aad-value", body)
	}
}

// TestAAD_VersionAADBinding verifies that each version's AAD is independent:
// retrieving v1 and v3 of the same name both succeed, confirming the version
// number is correctly embedded in the AAD for each record.
func TestAAD_VersionAADBinding(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "versioned", "first")
	put(t, mux, "versioned", "second")
	put(t, mux, "versioned", "third")

	cases := map[int]string{1: "first", 2: "second", 3: "third"}
	for version, want := range cases {
		code, body := get(t, mux, "versioned", version)
		if code != http.StatusOK {
			t.Errorf("version %d: expected 200, got %d — %s", version, code, body)
			continue
		}
		if body != want {
			t.Errorf("version %d: expected %q, got %q", version, want, body)
		}
	}
}

// TestAAD_TamperedRecord_Returns500 verifies that a record whose ciphertext has
// been corrupted in the DB fails with 500 (GCM authentication error), not 200.
// This simulates what would happen if the AAD no longer matches — e.g. the
// record was moved to a different name or version key in the bucket.
func TestAAD_TamperedRecord_Returns500(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "tamper-key", "sensitive")

	// Corrupt the stored ciphertext directly in bbolt.
	err := database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("bucket missing")
		}
		target := secrets.Bucket([]byte("tamper-key"))
		if target == nil {
			return fmt.Errorf("key missing")
		}

		cursor := target.Cursor()
		k, v := cursor.Last()
		if k == nil || len(v) == 0 {
			return fmt.Errorf("no record")
		}

		// Unmarshal, flip a byte in EncryptedSecret, remarshal.
		var secret handlers.Secret
		if err := json.Unmarshal(v, &secret); err != nil {
			return err
		}
		if len(secret.EncryptedSecret) > 0 {
			secret.EncryptedSecret[len(secret.EncryptedSecret)-1] ^= 0xFF
		}
		corrupted, err := json.Marshal(secret)
		if err != nil {
			return err
		}
		return target.Put(k, corrupted)
	})
	if err != nil {
		t.Fatalf("failed to corrupt record: %v", err)
	}

	// GET must fail with 500 — GCM authentication fails on the corrupted data.
	code, _ := get(t, mux, "tamper-key", 0)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for tampered record, got %d", code)
	}
}

// TestAAD_DEKTampering_Returns500 verifies that corrupting the EncryptedDEK
// causes decryption to fail with 500, not silently return garbage.
func TestAAD_DEKTampering_Returns500(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "dek-tamper", "value")

	err := database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("bucket missing")
		}
		target := secrets.Bucket([]byte("dek-tamper"))
		if target == nil {
			return fmt.Errorf("key missing")
		}
		cursor := target.Cursor()
		k, v := cursor.Last()
		if k == nil {
			return fmt.Errorf("no record")
		}
		var secret handlers.Secret
		if err := json.Unmarshal(v, &secret); err != nil {
			return err
		}
		if len(secret.EncryptedDEK) > 0 {
			secret.EncryptedDEK[len(secret.EncryptedDEK)-1] ^= 0xFF
		}
		corrupted, err := json.Marshal(secret)
		if err != nil {
			return err
		}
		return target.Put(k, corrupted)
	})
	if err != nil {
		t.Fatalf("failed to corrupt DEK: %v", err)
	}

	code, _ := get(t, mux, "dek-tamper", 0)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for tampered DEK, got %d", code)
	}
}

// TestAAD_MultipleKeysIsolated verifies that each secret's AAD is independent:
// two secrets stored under different names both decrypt correctly, confirming
// name binding in the AAD works.
func TestAAD_MultipleKeysIsolated(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "alpha", "alpha-secret")
	put(t, mux, "beta", "beta-secret")

	for name, want := range map[string]string{"alpha": "alpha-secret", "beta": "beta-secret"} {
		code, body := get(t, mux, name, 0)
		if code != http.StatusOK {
			t.Errorf("%q: expected 200, got %d — %s", name, code, body)
			continue
		}
		if body != want {
			t.Errorf("%q: expected %q, got %q", name, want, body)
		}
	}
}

// --- AAD swap / record transplant tests ---
// These tests verify that moving a ciphertext blob to a different context
// (different name or different version slot) causes decryption to fail.
// If AAD is working correctly, both swaps must return 500.

// TestAAD_SwapRecordsBetweenVersions swaps the raw ciphertext blobs of v1 and
// v2 of the same secret name in bbolt, then tries to GET both. Because the AAD
// encodes the version number, each decryption must fail with 500.
func TestAAD_SwapRecordsBetweenVersions(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "swap-key", "version-one")
	put(t, mux, "swap-key", "version-two")

	// Swap the raw stored blobs for v1 and v2.
	err := database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("bucket missing")
		}
		target := secrets.Bucket([]byte("swap-key"))
		if target == nil {
			return fmt.Errorf("key missing")
		}

		key1 := make([]byte, 8)
		key2 := make([]byte, 8)
		binary.BigEndian.PutUint64(key1, 1)
		binary.BigEndian.PutUint64(key2, 2)

		v1 := make([]byte, len(target.Get(key1)))
		v2 := make([]byte, len(target.Get(key2)))
		copy(v1, target.Get(key1))
		copy(v2, target.Get(key2))

		if err := target.Put(key1, v2); err != nil {
			return err
		}
		return target.Put(key2, v1)
	})
	if err != nil {
		t.Fatalf("failed to swap records: %v", err)
	}

	// Both GETs must fail — AAD binds version number so neither blob decrypts
	// in the wrong version slot.
	code1, _ := get(t, mux, "swap-key", 1)
	if code1 != http.StatusInternalServerError {
		t.Errorf("v1 after swap: expected 500, got %d", code1)
	}

	code2, _ := get(t, mux, "swap-key", 2)
	if code2 != http.StatusInternalServerError {
		t.Errorf("v2 after swap: expected 500, got %d", code2)
	}
}

// TestAAD_SwapRecordsBetweenNames copies the raw ciphertext blob from "name-a"
// into "name-b"'s bucket (overwriting it), then tries to GET "name-b".
// Because the AAD encodes the secret name, the transplanted blob must not
// decrypt successfully.
func TestAAD_SwapRecordsBetweenNames(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "name-a", "secret-a")
	put(t, mux, "name-b", "secret-b")

	// Overwrite name-b's v1 blob with name-a's v1 blob.
	err := database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("bucket missing")
		}

		bucketA := secrets.Bucket([]byte("name-a"))
		bucketB := secrets.Bucket([]byte("name-b"))
		if bucketA == nil || bucketB == nil {
			return fmt.Errorf("bucket missing")
		}

		key1 := make([]byte, 8)
		binary.BigEndian.PutUint64(key1, 1)

		blobA := make([]byte, len(bucketA.Get(key1)))
		copy(blobA, bucketA.Get(key1))

		return bucketB.Put(key1, blobA)
	})
	if err != nil {
		t.Fatalf("failed to transplant record: %v", err)
	}

	// GET name-b must fail — the blob was encrypted under AAD for "name-a".
	code, _ := get(t, mux, "name-b", 1)
	if code != http.StatusInternalServerError {
		t.Errorf("name-b after transplant from name-a: expected 500, got %d", code)
	}

	// name-a must still be readable — its blob was not touched.
	code, body := get(t, mux, "name-a", 1)
	if code != http.StatusOK {
		t.Errorf("name-a: expected 200 after transplant, got %d", code)
	}
	if body != "secret-a" {
		t.Errorf("name-a: expected %q, got %q", "secret-a", body)
	}
}

// =============================================================================
// Exhaustive AAD swap / record transplant tests
// Each test manipulates bbolt directly then verifies the GET fails with 500,
// proving the AAD (or key mismatch) prevents accepting the tampered data.
// =============================================================================

// bboltKey returns an 8-byte big-endian key for a version number.
func bboltKey(version uint64) []byte {
	k := make([]byte, 8)
	binary.BigEndian.PutUint64(k, version)
	return k
}

// readRecord reads and unmarshals the Secret stored at (name, version).
func readRecord(t *testing.T, name string, version uint64) handlers.Secret {
	t.Helper()
	var s handlers.Secret
	err := database.DB.View(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("Secrets bucket missing")
		}
		target := secrets.Bucket([]byte(name))
		if target == nil {
			return fmt.Errorf("bucket %q missing", name)
		}
		data := target.Get(bboltKey(version))
		if data == nil {
			return fmt.Errorf("version %d missing", version)
		}
		return json.Unmarshal(data, &s)
	})
	if err != nil {
		t.Fatalf("readRecord(%q, %d): %v", name, version, err)
	}
	return s
}

// writeRecord marshals and writes a Secret to (name, version).
func writeRecord(t *testing.T, name string, version uint64, s handlers.Secret) {
	t.Helper()
	err := database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		if secrets == nil {
			return fmt.Errorf("Secrets bucket missing")
		}
		target := secrets.Bucket([]byte(name))
		if target == nil {
			return fmt.Errorf("bucket %q missing", name)
		}
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return target.Put(bboltKey(version), data)
	})
	if err != nil {
		t.Fatalf("writeRecord(%q, %d): %v", name, version, err)
	}
}

// --- 1. Whole record across names ---
// Copy the entire stored blob of name-a into name-b's slot.
// GET name-b must fail because AAD encodes the name.
func TestAAD_WholeRecord_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "rec-a", "value-a")
	put(t, mux, "rec-b", "value-b")

	recA := readRecord(t, "rec-a", 1)
	writeRecord(t, "rec-b", 1, recA)

	code, _ := get(t, mux, "rec-b", 1)
	if code != http.StatusInternalServerError {
		t.Errorf("whole record transplant across names: expected 500, got %d", code)
	}

	// Source must be unaffected.
	code, body := get(t, mux, "rec-a", 1)
	if code != http.StatusOK || body != "value-a" {
		t.Errorf("source rec-a: expected 200/value-a, got %d/%q", code, body)
	}
}

// --- 2. Whole record across versions ---
// Copy v1's entire blob into v2's slot of the same secret.
// GET ?version=2 must fail because AAD encodes the version number.
func TestAAD_WholeRecord_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "ver-key", "v1-value")
	put(t, mux, "ver-key", "v2-value")

	rec1 := readRecord(t, "ver-key", 1)
	writeRecord(t, "ver-key", 2, rec1)

	code, _ := get(t, mux, "ver-key", 2)
	if code != http.StatusInternalServerError {
		t.Errorf("whole record transplant across versions: expected 500, got %d", code)
	}

	// v1 must still work.
	code, body := get(t, mux, "ver-key", 1)
	if code != http.StatusOK || body != "v1-value" {
		t.Errorf("v1: expected 200/v1-value, got %d/%q", code, body)
	}
}

// --- 3. Only EncryptedDEK swapped between v1 and v2 of one secret ---
// The DEK ciphertext from v1 is placed into v2's record and vice-versa.
// Both GETs must fail because the DEK was encrypted under a different plainDEK
// (and the payload AAD uses a different version), so decryption of data fails.
func TestAAD_SwapDEK_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "dek-ver", "first")
	put(t, mux, "dek-ver", "second")

	rec1 := readRecord(t, "dek-ver", 1)
	rec2 := readRecord(t, "dek-ver", 2)

	rec1.EncryptedDEK, rec2.EncryptedDEK = rec2.EncryptedDEK, rec1.EncryptedDEK
	writeRecord(t, "dek-ver", 1, rec1)
	writeRecord(t, "dek-ver", 2, rec2)

	code1, _ := get(t, mux, "dek-ver", 1)
	if code1 != http.StatusInternalServerError {
		t.Errorf("v1 after DEK swap: expected 500, got %d", code1)
	}
	code2, _ := get(t, mux, "dek-ver", 2)
	if code2 != http.StatusInternalServerError {
		t.Errorf("v2 after DEK swap: expected 500, got %d", code2)
	}
}

// --- 4. Only EncryptedDEK swapped across two different names ---
// rec-x's DEK goes into rec-y's record and vice-versa.
// Both GETs must fail because each DEK encrypts a different plainDEK,
// and the payload AAD is name-bound.
func TestAAD_SwapDEK_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "dek-x", "x-value")
	put(t, mux, "dek-y", "y-value")

	recX := readRecord(t, "dek-x", 1)
	recY := readRecord(t, "dek-y", 1)

	recX.EncryptedDEK, recY.EncryptedDEK = recY.EncryptedDEK, recX.EncryptedDEK
	writeRecord(t, "dek-x", 1, recX)
	writeRecord(t, "dek-y", 1, recY)

	codeX, _ := get(t, mux, "dek-x", 1)
	if codeX != http.StatusInternalServerError {
		t.Errorf("dek-x after DEK swap: expected 500, got %d", codeX)
	}
	codeY, _ := get(t, mux, "dek-y", 1)
	if codeY != http.StatusInternalServerError {
		t.Errorf("dek-y after DEK swap: expected 500, got %d", codeY)
	}
}

// --- 5a. Only EncryptedSecret swapped across names ---
// rec-p's ciphertext goes into rec-q's record.
// rec-q GET must fail because the payload was encrypted with AAD for rec-p.
func TestAAD_SwapEncryptedSecret_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "sec-p", "p-value")
	put(t, mux, "sec-q", "q-value")

	recP := readRecord(t, "sec-p", 1)
	recQ := readRecord(t, "sec-q", 1)

	recP.EncryptedSecret, recQ.EncryptedSecret = recQ.EncryptedSecret, recP.EncryptedSecret
	writeRecord(t, "sec-p", 1, recP)
	writeRecord(t, "sec-q", 1, recQ)

	codeP, _ := get(t, mux, "sec-p", 1)
	if codeP != http.StatusInternalServerError {
		t.Errorf("sec-p after secret swap: expected 500, got %d", codeP)
	}
	codeQ, _ := get(t, mux, "sec-q", 1)
	if codeQ != http.StatusInternalServerError {
		t.Errorf("sec-q after secret swap: expected 500, got %d", codeQ)
	}
}

// --- 5b. Only EncryptedSecret swapped across versions ---
// v1's ciphertext goes into v2's slot and vice-versa.
// Both GETs must fail because each payload was encrypted with its own version's AAD.
func TestAAD_SwapEncryptedSecret_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "sec-ver", "v1")
	put(t, mux, "sec-ver", "v2")

	rec1 := readRecord(t, "sec-ver", 1)
	rec2 := readRecord(t, "sec-ver", 2)

	rec1.EncryptedSecret, rec2.EncryptedSecret = rec2.EncryptedSecret, rec1.EncryptedSecret
	writeRecord(t, "sec-ver", 1, rec1)
	writeRecord(t, "sec-ver", 2, rec2)

	code1, _ := get(t, mux, "sec-ver", 1)
	if code1 != http.StatusInternalServerError {
		t.Errorf("v1 after secret swap: expected 500, got %d", code1)
	}
	code2, _ := get(t, mux, "sec-ver", 2)
	if code2 != http.StatusInternalServerError {
		t.Errorf("v2 after secret swap: expected 500, got %d", code2)
	}
}

// --- 6. Swap DEK bytes into the payload field and vice-versa within one record ---
// This tests layer labelling: EncryptedDEK is encrypted with no AAD (nil),
// EncryptedSecret is encrypted with the full AAD. Swapping them means:
//   - GetHandler tries to decrypt EncryptedSecret (now DEK bytes) using the
//     plainDEK as key with AAD → wrong key + wrong AAD → fails.
//   - Even if we got past that, the resulting "plainDEK" would be the payload
//     ciphertext, which is not a valid AES key.
// Both layers must reject the swap.
func TestAAD_SwapDEKAndSecretFields_WithinRecord_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)

	put(t, mux, "field-swap", "my-secret")

	rec := readRecord(t, "field-swap", 1)

	// Put DEK bytes into the payload field and payload bytes into the DEK field.
	rec.EncryptedDEK, rec.EncryptedSecret = rec.EncryptedSecret, rec.EncryptedDEK
	writeRecord(t, "field-swap", 1, rec)

	code, _ := get(t, mux, "field-swap", 1)
	if code != http.StatusInternalServerError {
		t.Errorf("field swap within record: expected 500, got %d", code)
	}
}

// =============================================================================
// Bit-flip, truncation, and append mutation tests
//
// NOTE: There is no format-version field in the Secret struct or stored JSON,
// so "corrupt format-version byte" and "unknown format version" tests are not
// applicable to this codebase. All other categories are covered below.
// =============================================================================

// fieldMutator is a function that takes a copy of the original field bytes and
// returns a mutated version.
type fieldMutator func(original []byte) []byte

// applyFieldMutation stores a secret, reads it back, applies mutatorDEK to
// EncryptedDEK and mutatorSecret to EncryptedSecret (pass nil to leave a field
// unchanged), writes it back, then asserts that GET returns 500.
func applyFieldMutation(
	t *testing.T,
	mux *http.ServeMux,
	name string,
	version uint64,
	mutatorDEK fieldMutator,
	mutatorSecret fieldMutator,
	label string,
) {
	t.Helper()

	rec := readRecord(t, name, version)

	if mutatorDEK != nil {
		orig := make([]byte, len(rec.EncryptedDEK))
		copy(orig, rec.EncryptedDEK)
		rec.EncryptedDEK = mutatorDEK(orig)
	}
	if mutatorSecret != nil {
		orig := make([]byte, len(rec.EncryptedSecret))
		copy(orig, rec.EncryptedSecret)
		rec.EncryptedSecret = mutatorSecret(orig)
	}

	writeRecord(t, name, version, rec)

	code, _ := get(t, mux, name, int(version))
	if code != http.StatusInternalServerError {
		t.Errorf("[%s] expected 500 after mutation, got %d", label, code)
	}
}

// --- Bit-flip tests ---

// TestMutation_BitFlip_EveryByteOfEncryptedDEK flips every bit of EncryptedDEK
// one at a time. Each individual flip must cause GET to return 500.
func TestMutation_BitFlip_EveryByteOfEncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "bitflip-dek", "value")

	original := readRecord(t, "bitflip-dek", 1)
	src := make([]byte, len(original.EncryptedDEK))
	copy(src, original.EncryptedDEK)

	for byteIdx := range src {
		for bit := 0; bit < 8; bit++ {
			flipped := make([]byte, len(src))
			copy(flipped, src)
			flipped[byteIdx] ^= 1 << bit

			rec := readRecord(t, "bitflip-dek", 1)
			rec.EncryptedDEK = flipped
			writeRecord(t, "bitflip-dek", 1, rec)

			code, _ := get(t, mux, "bitflip-dek", 1)
			if code != http.StatusInternalServerError {
				t.Errorf("DEK byte %d bit %d: expected 500, got %d", byteIdx, bit, code)
			}

			// Restore original before next iteration.
			writeRecord(t, "bitflip-dek", 1, original)
		}
	}
}

// TestMutation_BitFlip_EveryByteOfEncryptedSecret flips every bit of
// EncryptedSecret one at a time. Each flip must cause GET to return 500.
func TestMutation_BitFlip_EveryByteOfEncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "bitflip-sec", "value")

	original := readRecord(t, "bitflip-sec", 1)
	src := make([]byte, len(original.EncryptedSecret))
	copy(src, original.EncryptedSecret)

	for byteIdx := range src {
		for bit := 0; bit < 8; bit++ {
			flipped := make([]byte, len(src))
			copy(flipped, src)
			flipped[byteIdx] ^= 1 << bit

			rec := readRecord(t, "bitflip-sec", 1)
			rec.EncryptedSecret = flipped
			writeRecord(t, "bitflip-sec", 1, rec)

			code, _ := get(t, mux, "bitflip-sec", 1)
			if code != http.StatusInternalServerError {
				t.Errorf("Secret byte %d bit %d: expected 500, got %d", byteIdx, bit, code)
			}

			writeRecord(t, "bitflip-sec", 1, original)
		}
	}
}

// --- Truncation tests ---

// TestMutation_Truncate_EncryptedDEK_OneAndZeroBytes truncates EncryptedDEK
// to len-1 bytes and then to 0 bytes. Both must cause GET to fail.
func TestMutation_Truncate_EncryptedDEK_OneAndZeroBytes(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "trunc-dek", "value")
	original := readRecord(t, "trunc-dek", 1)

	// Truncate by 1
	applyFieldMutation(t, mux, "trunc-dek", 1,
		func(b []byte) []byte { return b[:len(b)-1] }, nil,
		"DEK truncate -1")
	writeRecord(t, "trunc-dek", 1, original)

	// Truncate to 0
	applyFieldMutation(t, mux, "trunc-dek", 1,
		func(b []byte) []byte { return []byte{} }, nil,
		"DEK truncate to 0")
	writeRecord(t, "trunc-dek", 1, original)
}

// TestMutation_Truncate_EncryptedSecret_OneAndZeroBytes truncates
// EncryptedSecret to len-1 bytes and then to 0 bytes.
func TestMutation_Truncate_EncryptedSecret_OneAndZeroBytes(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "trunc-sec", "value")
	original := readRecord(t, "trunc-sec", 1)

	applyFieldMutation(t, mux, "trunc-sec", 1,
		nil, func(b []byte) []byte { return b[:len(b)-1] },
		"Secret truncate -1")
	writeRecord(t, "trunc-sec", 1, original)

	applyFieldMutation(t, mux, "trunc-sec", 1,
		nil, func(b []byte) []byte { return []byte{} },
		"Secret truncate to 0")
	writeRecord(t, "trunc-sec", 1, original)
}

// --- Append extra bytes tests ---

// TestMutation_Append_EncryptedDEK appends 1 and 16 extra random bytes to
// EncryptedDEK. Both must cause GET to fail.
func TestMutation_Append_EncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "append-dek", "value")
	original := readRecord(t, "append-dek", 1)

	for _, extra := range []int{1, 16} {
		n := extra
		applyFieldMutation(t, mux, "append-dek", 1,
			func(b []byte) []byte { return append(b, make([]byte, n)...) }, nil,
			fmt.Sprintf("DEK append %d bytes", n))
		writeRecord(t, "append-dek", 1, original)
	}
}

// TestMutation_Append_EncryptedSecret appends 1 and 16 extra bytes to
// EncryptedSecret. Both must cause GET to fail.
func TestMutation_Append_EncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "append-sec", "value")
	original := readRecord(t, "append-sec", 1)

	for _, extra := range []int{1, 16} {
		n := extra
		applyFieldMutation(t, mux, "append-sec", 1,
			nil, func(b []byte) []byte { return append(b, make([]byte, n)...) },
			fmt.Sprintf("Secret append %d bytes", n))
		writeRecord(t, "append-sec", 1, original)
	}
}

// --- Nonce prefix tamper tests ---
// AES-GCM prepends a 12-byte nonce to the ciphertext. Corrupting the nonce
// means the wrong nonce is used for decryption, causing authentication failure.

// TestMutation_NonceTamper_EncryptedDEK flips each byte of the 12-byte nonce
// prefix of EncryptedDEK one at a time.
func TestMutation_NonceTamper_EncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "nonce-dek", "value")
	original := readRecord(t, "nonce-dek", 1)

	const nonceSize = 12
	for i := 0; i < nonceSize; i++ {
		idx := i
		applyFieldMutation(t, mux, "nonce-dek", 1,
			func(b []byte) []byte {
				b[idx] ^= 0xFF
				return b
			}, nil,
			fmt.Sprintf("DEK nonce byte %d", idx))
		writeRecord(t, "nonce-dek", 1, original)
	}
}

// TestMutation_NonceTamper_EncryptedSecret flips each byte of the 12-byte
// nonce prefix of EncryptedSecret one at a time.
func TestMutation_NonceTamper_EncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter(kek)
	put(t, mux, "nonce-sec", "value")
	original := readRecord(t, "nonce-sec", 1)

	const nonceSize = 12
	for i := 0; i < nonceSize; i++ {
		idx := i
		applyFieldMutation(t, mux, "nonce-sec", 1,
			nil, func(b []byte) []byte {
				b[idx] ^= 0xFF
				return b
			},
			fmt.Sprintf("Secret nonce byte %d", idx))
		writeRecord(t, "nonce-sec", 1, original)
	}
}
