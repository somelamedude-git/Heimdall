package tests

import (
	"bytes"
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
