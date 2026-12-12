package tests

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"Heimdall/handlers"
)

func newStore(t *testing.T) *handlers.Store {
	t.Helper()
	return handlers.MakeStore(validKey)
}

func makeRouter(s *handlers.Store) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /put/{name}", s.PutHandler)
	mux.HandleFunc("GET /get/{name}", s.GetHandler)
	return mux
}

// --- PutHandler ---

func TestPutHandler_StoresSecret(t *testing.T) {
	mux := makeRouter(newStore(t))

	req := httptest.NewRequest(http.MethodPut, "/put/mykey", bytes.NewBufferString("my-secret-value"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d — body: %s", w.Code, w.Body.String())
	}
}

func TestPutHandler_OverwritesExistingSecret(t *testing.T) {
	mux := makeRouter(newStore(t))

	put := func(value string) {
		req := httptest.NewRequest(http.MethodPut, "/put/key1", bytes.NewBufferString(value))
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
	mux := makeRouter(newStore(t))

	req := httptest.NewRequest(http.MethodPut, "/put/emptykey", bytes.NewBufferString(""))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for empty body, got %d", w.Code)
	}
}

// --- GetHandler ---

func TestGetHandler_ReturnsStoredSecret(t *testing.T) {
	mux := makeRouter(newStore(t))

	secret := "super-secret-password"
	req := httptest.NewRequest(http.MethodPut, "/put/pw", bytes.NewBufferString(secret))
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
	mux := makeRouter(newStore(t))

	req := httptest.NewRequest(http.MethodGet, "/get/nonexistent", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestGetHandler_MultipleSecrets(t *testing.T) {
	mux := makeRouter(newStore(t))

	secrets := map[string]string{
		"alpha": "value-alpha",
		"beta":  "value-beta",
		"gamma": "value-gamma",
	}
	for name, val := range secrets {
		req := httptest.NewRequest(http.MethodPut, "/put/"+name, bytes.NewBufferString(val))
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

// --- Bug: PutHandler stores nil on encryption error ---

func TestPutHandler_InvalidKey_DoesNotStoreNil(t *testing.T) {
	// 8-byte key will cause aes.NewCipher to fail.
	badStore := handlers.MakeStore([]byte("shortkey"))
	mux := makeRouter(badStore)

	req := httptest.NewRequest(http.MethodPut, "/put/x", bytes.NewBufferString("val"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for bad key, got %d", w.Code)
	}

	// A subsequent GET must return 404, not 500 from decrypting nil.
	req = httptest.NewRequest(http.MethodGet, "/get/x", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after failed PUT, got %d — possible nil-store bug", w.Code)
	}
}

// --- Concurrency ---

func TestStore_ConcurrentPutGet(t *testing.T) {
	mux := makeRouter(newStore(t))

	req := httptest.NewRequest(http.MethodPut, "/put/concurrent", bytes.NewBufferString("initial"))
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
