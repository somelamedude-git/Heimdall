package tests

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"Heimdall/handlers"
)

// kek is a valid 32-byte Key-Encryption Key for tests.
var kek = []byte("12345678901234567890123456789012")

func newStore(t *testing.T) *handlers.Store {
	t.Helper()
	return handlers.MakeStore(nil)
}

// makeRouter mirrors how server.go wires handlers — KEK is injected per request.
func makeRouter(s *handlers.Store, k []byte) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", func(w http.ResponseWriter, r *http.Request) {
		s.PutHandler(w, r, k)
	})
	mux.HandleFunc("GET /get/{name}", func(w http.ResponseWriter, r *http.Request) {
		s.GetHandler(w, r, k)
	})
	return mux
}

// --- PutHandler ---

func TestPutHandler_StoresSecret(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

	req := httptest.NewRequest(http.MethodPost, "/put/mykey", bytes.NewBufferString("my-secret-value"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — body: %s", w.Code, w.Body.String())
	}
}

func TestPutHandler_OverwritesExistingSecret(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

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
	mux := makeRouter(newStore(t), kek)

	req := httptest.NewRequest(http.MethodPost, "/put/emptykey", bytes.NewBufferString(""))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for empty body, got %d", w.Code)
	}
}

func TestPutHandler_BadKEK_Returns500(t *testing.T) {
	// A KEK that is not a valid AES key length (8 bytes) must cause EncryptGCM
	// of the DEK to fail, returning 500 without storing anything.
	badKEK := []byte("shortkey")
	mux := makeRouter(newStore(t), badKEK)

	req := httptest.NewRequest(http.MethodPost, "/put/x", bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for bad KEK, got %d", w.Code)
	}

	// Nothing should have been stored — GET must return 404.
	req = httptest.NewRequest(http.MethodGet, "/get/x", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after failed PUT, got %d", w.Code)
	}
}

// --- GetHandler ---

func TestGetHandler_ReturnsStoredSecret(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

	secret := "super-secret-password"
	req := httptest.NewRequest(http.MethodPost, "/put/pw", bytes.NewBufferString(secret))
	mux.ServeHTTP(httptest.NewRecorder(), req)

	req = httptest.NewRequest(http.MethodGet, "/get/pw", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	got, _ := io.ReadAll(w.Body)
	if string(got) != secret {
		t.Fatalf("expected %q, got %q", secret, string(got))
	}
}

func TestGetHandler_NotFound(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

	req := httptest.NewRequest(http.MethodGet, "/get/nonexistent", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestGetHandler_MultipleSecrets(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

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
	// Store a secret with the correct KEK, then try to retrieve it with a
	// different KEK — DEK decryption must fail with 500.
	store := newStore(t)
	putMux := makeRouter(store, kek)
	req := httptest.NewRequest(http.MethodPost, "/put/secret", bytes.NewBufferString("value"))
	putMux.ServeHTTP(httptest.NewRecorder(), req)

	wrongKEK := []byte("99999999999999999999999999999999")
	getMux := makeRouter(store, wrongKEK)
	req = httptest.NewRequest(http.MethodGet, "/get/secret", nil)
	w := httptest.NewRecorder()
	getMux.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when decrypting with wrong KEK, got %d", w.Code)
	}
}

// --- Concurrency ---

func TestStore_ConcurrentPutGet(t *testing.T) {
	mux := makeRouter(newStore(t), kek)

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
