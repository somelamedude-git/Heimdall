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

	database "Heimdall/bbolt_db"
	"Heimdall/handlers"

	bolt "go.etcd.io/bbolt"
)

// kek is a valid 32-byte Key-Encryption Key for tests.
var kek = []byte("12345678901234567890123456789012")

// setupDB opens a fresh bbolt DB in a temp file, registers kek via AddKey,
// and returns a cleanup function.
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

	if err := handlers.AddKey(kek); err != nil {
		db.Close()
		os.Remove(f.Name())
		t.Fatalf("AddKey: %v", err)
	}

	return func() {
		db.Close()
		os.Remove(f.Name())
	}
}

// makeRouter mirrors server.go — both handlers now read the KEK from the DB.
func makeRouter() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", handlers.PutHandler)
	mux.HandleFunc("GET /get/{name}", handlers.GetHandler)
	return mux
}

// makeFullRouter adds DESTROY and DELETE routes alongside PUT and GET.
func makeFullRouter() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", handlers.PutHandler)
	mux.HandleFunc("GET /get/{name}", handlers.GetHandler)
	mux.HandleFunc("DESTROY /delete/{name}", handlers.DestroyHandler)
	mux.HandleFunc("DELETE /delete/{name}", handlers.DeleteHandler)
	return mux
}

// put stores a secret and asserts 204.
func put(t *testing.T, mux *http.ServeMux, name, value string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewBufferString(value))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("PUT %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
	}
}

// get retrieves a secret, optionally with ?version=N.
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

// destroy sends a DESTROY request, optionally with ?version=N.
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

// fieldMutator takes a copy of the original field bytes and returns a mutated version.
type fieldMutator func(original []byte) []byte

// applyFieldMutation mutates EncryptedDEK and/or EncryptedSecret of a stored
// record and asserts that GET returns 500.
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

// =============================================================================
// PutHandler
// =============================================================================

func TestPutHandler_StoresSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	req := httptest.NewRequest(http.MethodPost, "/put/mykey", bytes.NewBufferString("my-secret-value"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", w.Code, w.Body.String())
	}
}

func TestPutHandler_EmptyBody(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	req := httptest.NewRequest(http.MethodPost, "/put/emptykey", bytes.NewBufferString(""))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for empty body, got %d", w.Code)
	}
}

func TestPutHandler_NoActiveKey_Returns500(t *testing.T) {
	// DB is open but AddKey has NOT been called — no ActivePointer bucket.
	f, err := os.CreateTemp("", "heimdall-nokey-*.db")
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
	defer db.Close()

	mux := makeRouter()
	req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when no active key, got %d", w.Code)
	}
}

// =============================================================================
// GetHandler
// =============================================================================

func TestGetHandler_ReturnsStoredSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "pw", "super-secret-password")
	code, body := get(t, mux, "pw", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "super-secret-password" {
		t.Fatalf("expected %q, got %q", "super-secret-password", body)
	}
}

func TestGetHandler_NotFound_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	code, _ := get(t, mux, "nonexistent", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", code)
	}
}

func TestGetHandler_MultipleSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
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
			t.Errorf("%q: expected 200, got %d", name, code)
			continue
		}
		if got != want {
			t.Errorf("%q: expected %q, got %q", name, want, got)
		}
	}
}

// =============================================================================
// Versioning
// =============================================================================

func TestVersioning_EachPutIncrementsVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")
	put(t, mux, "mykey", "v3")
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d — %s", code, body)
	}
	if body != "v3" {
		t.Fatalf("expected %q, got %q", "v3", body)
	}
}

func TestVersioning_GetSpecificVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "mykey", "first")
	put(t, mux, "mykey", "second")
	put(t, mux, "mykey", "third")
	for _, tc := range []struct {
		v    int
		want string
	}{{1, "first"}, {2, "second"}, {3, "third"}} {
		code, body := get(t, mux, "mykey", tc.v)
		if code != http.StatusOK {
			t.Errorf("v%d: expected 200, got %d — %s", tc.v, code, body)
		} else if body != tc.want {
			t.Errorf("v%d: expected %q, got %q", tc.v, tc.want, body)
		}
	}
}

func TestVersioning_GetNonExistentVersion_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "mykey", "only")
	code, _ := get(t, mux, "mykey", 99)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", code)
	}
}

func TestVersioning_InvalidVersionParam_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "mykey", "value")
	req := httptest.NewRequest(http.MethodGet, "/get/mykey?version=notanumber", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestVersioning_DifferentKeysDontShareVersions(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "alpha", "alpha-v1")
	put(t, mux, "alpha", "alpha-v2")
	put(t, mux, "beta", "beta-v1")
	if code, body := get(t, mux, "beta", 1); code != http.StatusOK || body != "beta-v1" {
		t.Errorf("beta v1: got %d %q", code, body)
	}
	if code, body := get(t, mux, "alpha", 1); code != http.StatusOK || body != "alpha-v1" {
		t.Errorf("alpha v1: got %d %q", code, body)
	}
}

func TestVersioning_VersionsStartAtOne(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "mykey", "first")
	code, body := get(t, mux, "mykey", 1)
	if code != http.StatusOK || body != "first" {
		t.Fatalf("expected 200/first, got %d/%q", code, body)
	}
}

// =============================================================================
// Concurrency
// =============================================================================

func TestStore_ConcurrentPutGet(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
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
	mux := makeRouter()
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		val := fmt.Sprintf("value-%d", i)
		go func(v string) {
			defer func() { done <- struct{}{} }()
			req := httptest.NewRequest(http.MethodPost, "/put/concurrent-write", bytes.NewBufferString(v))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			// 204 = success, 409 = lost optimistic-lock race (also acceptable)
			if w.Code != http.StatusNoContent && w.Code != http.StatusConflict {
				t.Errorf("concurrent PUT: expected 204 or 409, got %d", w.Code)
			}
		}(val)
	}
	for i := 0; i < 10; i++ {
		<-done
	}
}

// =============================================================================
// Persistence
// =============================================================================

func TestPutHandler_PersistsAcrossDBReopen(t *testing.T) {
	f, err := os.CreateTemp("", "heimdall-persist-*.db")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	defer os.Remove(f.Name())

	db1, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	database.DB = db1
	if err := handlers.AddKey(kek); err != nil {
		t.Fatalf("AddKey db1: %v", err)
	}
	put(t, makeRouter(), "persist-key", "persist-value")
	db1.Close()

	db2, err := bolt.Open(f.Name(), 0600, nil)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	database.DB = db2
	defer db2.Close()

	code, body := get(t, makeRouter(), "persist-key", 0)
	if code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d — %s", code, body)
	}
	if body != "persist-value" {
		t.Fatalf("expected %q, got %q", "persist-value", body)
	}
}

// =============================================================================
// 50-goroutine concurrent PUT test
// =============================================================================

func TestConcurrent_50PutsAllVersionsExistOnce(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	const n = 50

	wg := make(chan struct{}, n)
	for i := 1; i <= n; i++ {
		val := fmt.Sprintf("value-%d", i)
		go func(v string) {
			defer func() { wg <- struct{}{} }()
			req := httptest.NewRequest(http.MethodPost, "/put/shared-key", bytes.NewBufferString(v))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusNoContent && w.Code != http.StatusConflict {
				t.Errorf("concurrent PUT %q: expected 204/409, got %d — %s", v, w.Code, w.Body.String())
			}
		}(val)
	}
	for i := 0; i < n; i++ {
		<-wg
	}

	// Collect all versions that were actually written.
	seen := make(map[string]int)
	for version := 1; version <= n; version++ {
		code, body := get(t, mux, "shared-key", version)
		if code == http.StatusOK {
			seen[body]++
		} else if code != http.StatusNotFound {
			t.Errorf("version %d: unexpected code %d", version, code)
		}
	}
	// Each value that was stored must appear exactly once.
	for val, count := range seen {
		if count != 1 {
			t.Errorf("value %q appeared %d times", val, count)
		}
	}
	// Version n+1 must not exist.
	if code, _ := get(t, mux, "shared-key", n+1); code != http.StatusNotFound {
		t.Errorf("version %d should not exist, got %d", n+1, code)
	}
}

// =============================================================================
// DestroyHandler
// =============================================================================

func TestDestroyHandler_DeletesLatestVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")
	code, body := destroy(t, mux, "mykey", 0)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}
	code, got := get(t, mux, "mykey", 0)
	if code != http.StatusOK || got != "v1" {
		t.Fatalf("expected v1 after deleting v2, got %d/%q", code, got)
	}
}

func TestDestroyHandler_DeletesSpecificVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	put(t, mux, "mykey", "v2")
	put(t, mux, "mykey", "v3")
	if code, body := destroy(t, mux, "mykey", 2); code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}
	if code, _ := get(t, mux, "mykey", 2); code != http.StatusNotFound {
		t.Fatalf("v2 should be gone, got %d", code)
	}
	if code, got := get(t, mux, "mykey", 1); code != http.StatusOK || got != "v1" {
		t.Errorf("v1: got %d/%q", code, got)
	}
	if code, got := get(t, mux, "mykey", 3); code != http.StatusOK || got != "v3" {
		t.Errorf("v3: got %d/%q", code, got)
	}
}

func TestDestroyHandler_NonExistentSecret_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	code, _ := destroy(t, mux, "doesnotexist", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", code)
	}
}

func TestDestroyHandler_NonExistentVersion_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	code, _ := destroy(t, mux, "mykey", 99)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", code)
	}
}

func TestDestroyHandler_InvalidVersion_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	req := httptest.NewRequest("DESTROY", "/delete/mykey?version=notanumber", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestDestroyHandler_MissingName_Returns400(t *testing.T) {
	defer setupDB(t)()
	req := httptest.NewRequest("DESTROY", "/delete/", nil)
	w := httptest.NewRecorder()
	handlers.DestroyHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestDestroyHandler_AllVersionsDeletedThenGetReturns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "only")
	if code, body := destroy(t, mux, "mykey", 1); code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — %s", code, body)
	}
	code, _ := get(t, mux, "mykey", 0)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting all versions, got %d", code)
	}
}

func TestDestroyHandler_DoesNotAffectOtherSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "alpha", "alpha-value")
	put(t, mux, "beta", "beta-value")
	destroy(t, mux, "alpha", 1)
	if code, got := get(t, mux, "beta", 0); code != http.StatusOK || got != "beta-value" {
		t.Fatalf("beta: expected 200/beta-value, got %d/%q", code, got)
	}
}

func TestDestroyHandler_ZeroVersionParam_Returns400(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	req := httptest.NewRequest("DESTROY", "/delete/mykey?version=0", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

// =============================================================================
// DeleteHandler (soft delete / tombstone)
// =============================================================================

func TestDeleteHandler_SoftDeleteReturns204(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "value")
	softDelete(t, mux, "mykey")
}

func TestDeleteHandler_GetAfterSoftDelete_Returns410(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "value")
	softDelete(t, mux, "mykey")
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusGone {
		t.Fatalf("expected 410, got %d — %s", code, body)
	}
}

func TestDeleteHandler_GetSpecificVersionAfterSoftDelete_StillReturnsData(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	softDelete(t, mux, "mykey")
	code, body := get(t, mux, "mykey", 1)
	if code != http.StatusOK || body != "v1" {
		t.Fatalf("expected 200/v1, got %d/%q", code, body)
	}
}

func TestDeleteHandler_PutAfterSoftDelete_ResurrectsSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "original")
	softDelete(t, mux, "mykey")
	put(t, mux, "mykey", "resurrected")
	code, body := get(t, mux, "mykey", 0)
	if code != http.StatusOK || body != "resurrected" {
		t.Fatalf("expected 200/resurrected, got %d/%q", code, body)
	}
}

func TestDeleteHandler_NonExistentSecret_Returns404(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	req := httptest.NewRequest(http.MethodDelete, "/delete/nonexistent", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestDeleteHandler_MissingName_Returns400(t *testing.T) {
	defer setupDB(t)()
	req := httptest.NewRequest(http.MethodDelete, "/delete/", nil)
	w := httptest.NewRecorder()
	handlers.DeleteHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestDeleteHandler_MultipleSoftDeletes_EachAddsVersion(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "mykey", "v1")
	softDelete(t, mux, "mykey")
	softDelete(t, mux, "mykey")
	code, _ := get(t, mux, "mykey", 0)
	if code != http.StatusGone {
		t.Fatalf("expected 410, got %d", code)
	}
	if code, body := get(t, mux, "mykey", 1); code != http.StatusOK || body != "v1" {
		t.Fatalf("v1: got %d/%q", code, body)
	}
}

func TestDeleteHandler_DoesNotAffectOtherSecrets(t *testing.T) {
	defer setupDB(t)()
	mux := makeFullRouter()
	put(t, mux, "alpha", "alpha-value")
	put(t, mux, "beta", "beta-value")
	softDelete(t, mux, "alpha")
	if code, body := get(t, mux, "beta", 0); code != http.StatusOK || body != "beta-value" {
		t.Fatalf("beta: got %d/%q", code, body)
	}
}

// =============================================================================
// Name validation
// =============================================================================

func TestPutHandler_NameTooLong_Returns400(t *testing.T) {
	defer setupDB(t)()
	longName := string(make([]byte, 129))
	for i := range []byte(longName) {
		longName = longName[:i] + "a" + longName[i+1:]
	}
	req := httptest.NewRequest(http.MethodPost, "/put/"+longName, bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	handlers.PutHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestPutHandler_InvalidCharactersInName_Returns400(t *testing.T) {
	defer setupDB(t)()
	for _, name := range []string{"hello world", "key@domain", "key#1", "key!"} {
		req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
		req.SetPathValue("name", name)
		w := httptest.NewRecorder()
		handlers.PutHandler(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("name %q: expected 400, got %d", name, w.Code)
		}
	}
}

func TestPutHandler_ValidSpecialCharsInName(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	for _, name := range []string{"my-secret", "my_secret", "my.secret"} {
		req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewBufferString("val"))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Errorf("name %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
		}
	}
	// / can't be a URL segment — call directly.
	req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
	req.SetPathValue("name", "dir/secret")
	w := httptest.NewRecorder()
	handlers.PutHandler(w, req)
	if w.Code != http.StatusNoContent {
		t.Errorf("dir/secret: expected 204, got %d — %s", w.Code, w.Body.String())
	}
}

func TestGetHandler_InvalidName_Returns400(t *testing.T) {
	defer setupDB(t)()
	req := httptest.NewRequest(http.MethodGet, "/get/x", nil)
	req.SetPathValue("name", "bad name!")
	w := httptest.NewRecorder()
	handlers.GetHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

// =============================================================================
// Body size limit (413)
// =============================================================================

func TestPutHandler_OversizedBody_Returns413(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	body := bytes.NewBuffer(make([]byte, 65*1024))
	req := httptest.NewRequest(http.MethodPost, "/put/mykey", body)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", w.Code)
	}
}

func TestPutHandler_ExactLimitBody_Succeeds(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	body := bytes.NewBuffer(make([]byte, 64*1024))
	req := httptest.NewRequest(http.MethodPost, "/put/mykey", body)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
}

// =============================================================================
// AAD binding tests
// =============================================================================

func TestAAD_GetWithCorrectContext(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "aad-key", "aad-value")
	code, body := get(t, mux, "aad-key", 0)
	if code != http.StatusOK || body != "aad-value" {
		t.Fatalf("expected 200/aad-value, got %d/%q", code, body)
	}
}

func TestAAD_VersionAADBinding(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "versioned", "first")
	put(t, mux, "versioned", "second")
	put(t, mux, "versioned", "third")
	for v, want := range map[int]string{1: "first", 2: "second", 3: "third"} {
		code, body := get(t, mux, "versioned", v)
		if code != http.StatusOK || body != want {
			t.Errorf("v%d: expected %q, got %d/%q", v, want, code, body)
		}
	}
}

func TestAAD_TamperedRecord_Returns500(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "tamper-key", "sensitive")
	database.DB.Update(func(tx *bolt.Tx) error {
		target := tx.Bucket([]byte("Secrets")).Bucket([]byte("tamper-key"))
		k, v := target.Cursor().Last()
		var s handlers.Secret
		json.Unmarshal(v, &s)
		s.EncryptedSecret[len(s.EncryptedSecret)-1] ^= 0xFF
		data, _ := json.Marshal(s)
		return target.Put(k, data)
	})
	code, _ := get(t, mux, "tamper-key", 0)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for tampered record, got %d", code)
	}
}

func TestAAD_DEKTampering_Returns500(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "dek-tamper", "value")
	database.DB.Update(func(tx *bolt.Tx) error {
		target := tx.Bucket([]byte("Secrets")).Bucket([]byte("dek-tamper"))
		k, v := target.Cursor().Last()
		var s handlers.Secret
		json.Unmarshal(v, &s)
		s.EncryptedDEK[len(s.EncryptedDEK)-1] ^= 0xFF
		data, _ := json.Marshal(s)
		return target.Put(k, data)
	})
	code, _ := get(t, mux, "dek-tamper", 0)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for tampered DEK, got %d", code)
	}
}

func TestAAD_MultipleKeysIsolated(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "alpha", "alpha-secret")
	put(t, mux, "beta", "beta-secret")
	for name, want := range map[string]string{"alpha": "alpha-secret", "beta": "beta-secret"} {
		code, body := get(t, mux, name, 0)
		if code != http.StatusOK || body != want {
			t.Errorf("%q: expected %q, got %d/%q", name, want, code, body)
		}
	}
}

// =============================================================================
// AAD swap / transplant tests
// =============================================================================

func TestAAD_SwapRecordsBetweenVersions(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "swap-key", "version-one")
	put(t, mux, "swap-key", "version-two")
	database.DB.Update(func(tx *bolt.Tx) error {
		target := tx.Bucket([]byte("Secrets")).Bucket([]byte("swap-key"))
		k1, k2 := bboltKey(1), bboltKey(2)
		v1 := append([]byte{}, target.Get(k1)...)
		v2 := append([]byte{}, target.Get(k2)...)
		target.Put(k1, v2)
		target.Put(k2, v1)
		return nil
	})
	if code, _ := get(t, mux, "swap-key", 1); code != http.StatusInternalServerError {
		t.Errorf("v1 after swap: expected 500, got %d", code)
	}
	if code, _ := get(t, mux, "swap-key", 2); code != http.StatusInternalServerError {
		t.Errorf("v2 after swap: expected 500, got %d", code)
	}
}

func TestAAD_SwapRecordsBetweenNames(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "name-a", "secret-a")
	put(t, mux, "name-b", "secret-b")
	database.DB.Update(func(tx *bolt.Tx) error {
		secrets := tx.Bucket([]byte("Secrets"))
		k1 := bboltKey(1)
		blobA := append([]byte{}, secrets.Bucket([]byte("name-a")).Get(k1)...)
		return secrets.Bucket([]byte("name-b")).Put(k1, blobA)
	})
	if code, _ := get(t, mux, "name-b", 1); code != http.StatusInternalServerError {
		t.Errorf("name-b after transplant: expected 500, got %d", code)
	}
	if code, body := get(t, mux, "name-a", 1); code != http.StatusOK || body != "secret-a" {
		t.Errorf("name-a: expected 200/secret-a, got %d/%q", code, body)
	}
}

func TestAAD_WholeRecord_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "rec-a", "value-a")
	put(t, mux, "rec-b", "value-b")
	recA := readRecord(t, "rec-a", 1)
	writeRecord(t, "rec-b", 1, recA)
	if code, _ := get(t, mux, "rec-b", 1); code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", code)
	}
	if code, body := get(t, mux, "rec-a", 1); code != http.StatusOK || body != "value-a" {
		t.Errorf("rec-a: expected 200/value-a, got %d/%q", code, body)
	}
}

func TestAAD_WholeRecord_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "ver-key", "v1-value")
	put(t, mux, "ver-key", "v2-value")
	writeRecord(t, "ver-key", 2, readRecord(t, "ver-key", 1))
	if code, _ := get(t, mux, "ver-key", 2); code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", code)
	}
}

func TestAAD_SwapDEK_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "dek-ver", "first")
	put(t, mux, "dek-ver", "second")
	r1, r2 := readRecord(t, "dek-ver", 1), readRecord(t, "dek-ver", 2)
	r1.EncryptedDEK, r2.EncryptedDEK = r2.EncryptedDEK, r1.EncryptedDEK
	writeRecord(t, "dek-ver", 1, r1)
	writeRecord(t, "dek-ver", 2, r2)
	if code, _ := get(t, mux, "dek-ver", 1); code != http.StatusInternalServerError {
		t.Errorf("v1: expected 500, got %d", code)
	}
	if code, _ := get(t, mux, "dek-ver", 2); code != http.StatusInternalServerError {
		t.Errorf("v2: expected 500, got %d", code)
	}
}

func TestAAD_SwapDEK_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "dek-x", "x-value")
	put(t, mux, "dek-y", "y-value")
	rx, ry := readRecord(t, "dek-x", 1), readRecord(t, "dek-y", 1)
	rx.EncryptedDEK, ry.EncryptedDEK = ry.EncryptedDEK, rx.EncryptedDEK
	writeRecord(t, "dek-x", 1, rx)
	writeRecord(t, "dek-y", 1, ry)
	if code, _ := get(t, mux, "dek-x", 1); code != http.StatusInternalServerError {
		t.Errorf("dek-x: expected 500, got %d", code)
	}
	if code, _ := get(t, mux, "dek-y", 1); code != http.StatusInternalServerError {
		t.Errorf("dek-y: expected 500, got %d", code)
	}
}

func TestAAD_SwapEncryptedSecret_AcrossNames_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "sec-p", "p-value")
	put(t, mux, "sec-q", "q-value")
	rp, rq := readRecord(t, "sec-p", 1), readRecord(t, "sec-q", 1)
	rp.EncryptedSecret, rq.EncryptedSecret = rq.EncryptedSecret, rp.EncryptedSecret
	writeRecord(t, "sec-p", 1, rp)
	writeRecord(t, "sec-q", 1, rq)
	if code, _ := get(t, mux, "sec-p", 1); code != http.StatusInternalServerError {
		t.Errorf("sec-p: expected 500, got %d", code)
	}
	if code, _ := get(t, mux, "sec-q", 1); code != http.StatusInternalServerError {
		t.Errorf("sec-q: expected 500, got %d", code)
	}
}

func TestAAD_SwapEncryptedSecret_AcrossVersions_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "sec-ver", "v1")
	put(t, mux, "sec-ver", "v2")
	r1, r2 := readRecord(t, "sec-ver", 1), readRecord(t, "sec-ver", 2)
	r1.EncryptedSecret, r2.EncryptedSecret = r2.EncryptedSecret, r1.EncryptedSecret
	writeRecord(t, "sec-ver", 1, r1)
	writeRecord(t, "sec-ver", 2, r2)
	if code, _ := get(t, mux, "sec-ver", 1); code != http.StatusInternalServerError {
		t.Errorf("v1: expected 500, got %d", code)
	}
	if code, _ := get(t, mux, "sec-ver", 2); code != http.StatusInternalServerError {
		t.Errorf("v2: expected 500, got %d", code)
	}
}

func TestAAD_SwapDEKAndSecretFields_WithinRecord_Fails(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "field-swap", "my-secret")
	rec := readRecord(t, "field-swap", 1)
	rec.EncryptedDEK, rec.EncryptedSecret = rec.EncryptedSecret, rec.EncryptedDEK
	writeRecord(t, "field-swap", 1, rec)
	if code, _ := get(t, mux, "field-swap", 1); code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", code)
	}
}

// =============================================================================
// Bit-flip, truncation, append, nonce tamper
// =============================================================================

func TestMutation_BitFlip_EveryByteOfEncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "bitflip-dek", "value")
	original := readRecord(t, "bitflip-dek", 1)
	src := append([]byte{}, original.EncryptedDEK...)
	for byteIdx := range src {
		for bit := 0; bit < 8; bit++ {
			flipped := append([]byte{}, src...)
			flipped[byteIdx] ^= 1 << bit
			rec := readRecord(t, "bitflip-dek", 1)
			rec.EncryptedDEK = flipped
			writeRecord(t, "bitflip-dek", 1, rec)
			if code, _ := get(t, mux, "bitflip-dek", 1); code != http.StatusInternalServerError {
				t.Errorf("DEK byte %d bit %d: expected 500, got %d", byteIdx, bit, code)
			}
			writeRecord(t, "bitflip-dek", 1, original)
		}
	}
}

func TestMutation_BitFlip_EveryByteOfEncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "bitflip-sec", "value")
	original := readRecord(t, "bitflip-sec", 1)
	src := append([]byte{}, original.EncryptedSecret...)
	for byteIdx := range src {
		for bit := 0; bit < 8; bit++ {
			flipped := append([]byte{}, src...)
			flipped[byteIdx] ^= 1 << bit
			rec := readRecord(t, "bitflip-sec", 1)
			rec.EncryptedSecret = flipped
			writeRecord(t, "bitflip-sec", 1, rec)
			if code, _ := get(t, mux, "bitflip-sec", 1); code != http.StatusInternalServerError {
				t.Errorf("Secret byte %d bit %d: expected 500, got %d", byteIdx, bit, code)
			}
			writeRecord(t, "bitflip-sec", 1, original)
		}
	}
}

func TestMutation_Truncate_EncryptedDEK_OneAndZeroBytes(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "trunc-dek", "value")
	original := readRecord(t, "trunc-dek", 1)
	applyFieldMutation(t, mux, "trunc-dek", 1, func(b []byte) []byte { return b[:len(b)-1] }, nil, "DEK truncate -1")
	writeRecord(t, "trunc-dek", 1, original)
	applyFieldMutation(t, mux, "trunc-dek", 1, func(b []byte) []byte { return []byte{} }, nil, "DEK truncate to 0")
	writeRecord(t, "trunc-dek", 1, original)
}

func TestMutation_Truncate_EncryptedSecret_OneAndZeroBytes(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "trunc-sec", "value")
	original := readRecord(t, "trunc-sec", 1)
	applyFieldMutation(t, mux, "trunc-sec", 1, nil, func(b []byte) []byte { return b[:len(b)-1] }, "Secret truncate -1")
	writeRecord(t, "trunc-sec", 1, original)
	applyFieldMutation(t, mux, "trunc-sec", 1, nil, func(b []byte) []byte { return []byte{} }, "Secret truncate to 0")
	writeRecord(t, "trunc-sec", 1, original)
}

func TestMutation_Append_EncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "append-dek", "value")
	original := readRecord(t, "append-dek", 1)
	for _, n := range []int{1, 16} {
		extra := n
		applyFieldMutation(t, mux, "append-dek", 1, func(b []byte) []byte { return append(b, make([]byte, extra)...) }, nil, fmt.Sprintf("DEK append %d", extra))
		writeRecord(t, "append-dek", 1, original)
	}
}

func TestMutation_Append_EncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "append-sec", "value")
	original := readRecord(t, "append-sec", 1)
	for _, n := range []int{1, 16} {
		extra := n
		applyFieldMutation(t, mux, "append-sec", 1, nil, func(b []byte) []byte { return append(b, make([]byte, extra)...) }, fmt.Sprintf("Secret append %d", extra))
		writeRecord(t, "append-sec", 1, original)
	}
}

func TestMutation_NonceTamper_EncryptedDEK(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "nonce-dek", "value")
	original := readRecord(t, "nonce-dek", 1)
	for i := 0; i < 12; i++ {
		idx := i
		applyFieldMutation(t, mux, "nonce-dek", 1, func(b []byte) []byte { b[idx] ^= 0xFF; return b }, nil, fmt.Sprintf("DEK nonce byte %d", idx))
		writeRecord(t, "nonce-dek", 1, original)
	}
}

func TestMutation_NonceTamper_EncryptedSecret(t *testing.T) {
	defer setupDB(t)()
	mux := makeRouter()
	put(t, mux, "nonce-sec", "value")
	original := readRecord(t, "nonce-sec", 1)
	for i := 0; i < 12; i++ {
		idx := i
		applyFieldMutation(t, mux, "nonce-sec", 1, nil, func(b []byte) []byte { b[idx] ^= 0xFF; return b }, fmt.Sprintf("Secret nonce byte %d", idx))
		writeRecord(t, "nonce-sec", 1, original)
	}
}
