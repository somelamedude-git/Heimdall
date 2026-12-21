package tests

// bench_handlers_test.go
//
// What it measures:
//   The full PUT and GET paths end-to-end through httptest: name validation,
//   body read, GenerateRandom DEK, two EncryptGCM calls, json.Marshal, one
//   bbolt Update (with fsync), and the reverse on GET.
//
// What can mislead you:
//   - bbolt fsyncs on every write commit. On a machine where the OS write cache
//     is absorbing fsyncs (e.g. a VM with writeback caching) PUT will appear
//     much faster than it really is on a real disk. A healthy PUT on spinning
//     rust is 2-10 ms; on SSD 0.1-1 ms. If you see PUT < 50 µs, your OS is
//     buffering the fsync.
//   - GET runs two bbolt Views (one for the secret, one for the KEK). Both are
//     read-only and do not fsync, so GET should be < 1 ms even on HDD.
//   - Warm vs cold: the first iteration after DB open is a cold read (page
//     fault + disk I/O). Subsequent iterations hit the OS page cache. The
//     BenchmarkGet_Cold test opens a fresh DB and immediately GETs to show the
//     cold cost.
//   - b.RunParallel measures throughput under concurrency. bbolt serialises
//     writes, so parallel PUT throughput is bounded by one fsync at a time.
//
// Run:
//   go test ./tests/... -run='^$' -bench='^BenchmarkPut|^BenchmarkGet' -benchmem -count=5
//
// Warning signs:
//   PUT ns/op < 50,000 (50 µs): OS is buffering fsyncs. Real durability cost
//     is hidden. Run with 'sync' mounted filesystem or check with hdparm -W0.
//   GET ns/op > PUT ns/op: unexpected; suggests KEK lookup is very slow.
//   Allocs/op growing with version count: memory leak in bucket traversal.

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	database "Heimdall/bbolt_db"
	"Heimdall/handlers"

	bolt "go.etcd.io/bbolt"
)

// benchTime is a fixed time used for AAD construction in crypto benchmarks.
var benchTime = time.Unix(1700000000, 0)

// openBenchDB opens a fresh temp bbolt DB, registers the test KEK, and
// returns the db and a cleanup function. Called once per benchmark, not per
// iteration, so the cost is excluded from b.N timing.
func openBenchDB(b *testing.B) (*bolt.DB, func()) {
	b.Helper()
	f, err := os.CreateTemp("", "heimdall-bench-*.db")
	if err != nil {
		b.Fatalf("create temp db: %v", err)
	}
	f.Close()

	db, err := bolt.Open(f.Name(), 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		b.Fatalf("open db: %v", err)
	}
	database.DB = db

	if err := handlers.AddKey(benchKEK); err != nil {
		db.Close()
		os.Remove(f.Name())
		b.Fatalf("AddKey: %v", err)
	}

	return db, func() {
		db.Close()
		os.Remove(f.Name())
	}
}

var benchKEK = []byte("12345678901234567890123456789012")

// benchPUT sends one POST /put/{name} and asserts 204.
func benchPUT(b *testing.B, mux *http.ServeMux, name string, body []byte) {
	b.Helper()
	req := httptest.NewRequest(http.MethodPost, "/put/"+name, bytes.NewReader(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		b.Fatalf("PUT %q: expected 204, got %d — %s", name, w.Code, w.Body.String())
	}
}

// benchGET sends one GET /get/{name} and asserts 200.
func benchGET(b *testing.B, mux *http.ServeMux, name string) {
	b.Helper()
	req := httptest.NewRequest(http.MethodGet, "/get/"+name, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		b.Fatalf("GET %q: expected 200, got %d — %s", name, w.Code, w.Body.String())
	}
}

func benchmarkPut(b *testing.B, payloadSize int) {
	b.Helper()
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, payloadSize)

	b.SetBytes(int64(payloadSize))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		name := fmt.Sprintf("bench-key-%d", i)
		benchPUT(b, mux, name, body)
	}
}

func benchmarkGet(b *testing.B, payloadSize int) {
	b.Helper()
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, payloadSize)

	// Seed one secret to read back.
	benchPUT(b, mux, "bench-get-key", body)

	b.SetBytes(int64(payloadSize))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		benchGET(b, mux, "bench-get-key")
	}
}

// --- PUT benchmarks ---

func BenchmarkPut_100B(b *testing.B)  { benchmarkPut(b, 100) }
func BenchmarkPut_1KB(b *testing.B)   { benchmarkPut(b, 1024) }
func BenchmarkPut_10KB(b *testing.B)  { benchmarkPut(b, 10*1024) }
func BenchmarkPut_64KB(b *testing.B)  { benchmarkPut(b, 64*1024) }

// --- GET benchmarks (warm — secret already in OS page cache) ---

func BenchmarkGet_Warm_100B(b *testing.B)  { benchmarkGet(b, 100) }
func BenchmarkGet_Warm_1KB(b *testing.B)   { benchmarkGet(b, 1024) }
func BenchmarkGet_Warm_10KB(b *testing.B)  { benchmarkGet(b, 10*1024) }
func BenchmarkGet_Warm_64KB(b *testing.B)  { benchmarkGet(b, 64*1024) }

// --- GET cold: open a fresh DB (no page cache) then immediately GET ---
// What it measures: first-read latency including OS page fault cost.
// The DB file was written and closed, then reopened — the page cache may still
// hold it on a lightly-loaded machine, but on a busy system this is cold.

func BenchmarkGet_Cold_1KB(b *testing.B) {
	// Pre-build N temp DBs outside the timed section, then measure only the
	// open + GET of each one. This gives a realistic cold-read cost including
	// bbolt file open and OS page-fault overhead.
	type coldDB struct {
		path string
	}
	dbs := make([]coldDB, b.N)
	body := make([]byte, 1024)

	for i := range dbs {
		f, _ := os.CreateTemp("", "heimdall-cold-*.db")
		f.Close()
		db, _ := bolt.Open(f.Name(), 0600, nil)
		database.DB = db
		handlers.AddKey(benchKEK) //nolint
		benchPUT(b, makeRouter(), "cold-key", body)
		db.Close()
		dbs[i] = coldDB{path: f.Name()}
	}

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		db, _ := bolt.Open(dbs[i].path, 0600, nil)
		database.DB = db
		req := httptest.NewRequest(http.MethodGet, "/get/cold-key", nil)
		w := httptest.NewRecorder()
		makeRouter().ServeHTTP(w, req)
		db.Close()
		if w.Code != http.StatusOK {
			b.Fatalf("cold GET: expected 200, got %d", w.Code)
		}
	}

	b.StopTimer()
	for _, d := range dbs {
		os.Remove(d.path)
	}
}

// --- GET latest vs specific version (many versions) ---
// Measures whether version-count affects GET latency.
// bbolt's B-tree cursor.Last() is O(log n) so it should be near-constant.

func BenchmarkGet_Latest_After100Versions(b *testing.B) {
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, 256)
	for i := 0; i < 100; i++ {
		benchPUT(b, mux, "many-versions", body)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchGET(b, mux, "many-versions")
	}
}

func BenchmarkGet_SpecificVersion_After100Versions(b *testing.B) {
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, 256)
	for i := 0; i < 100; i++ {
		benchPUT(b, mux, "many-versions-v", body)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "/get/many-versions-v?version=50", nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			b.Fatalf("expected 200, got %d", w.Code)
		}
	}
}

// --- Parallel GET (readers should not block each other under bbolt RLock) ---

func BenchmarkGet_Parallel_1KB(b *testing.B) {
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, 1024)
	benchPUT(b, mux, "parallel-key", body)

	b.SetBytes(1024)
	b.ReportAllocs()
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/get/parallel-key", nil)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				b.Errorf("parallel GET: expected 200, got %d", w.Code)
			}
		}
	})
}

// --- PUT to many different names (no bucket contention) ---

func BenchmarkPut_ManyNames_1KB(b *testing.B) {
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, 1024)

	b.SetBytes(1024)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		benchPUT(b, mux, fmt.Sprintf("key-%d", i), body)
	}
}

// --- PUT to one name (all versions in one bucket — contention) ---

func BenchmarkPut_OneName_1KB(b *testing.B) {
	db, cleanup := openBenchDB(b)
	defer cleanup()
	_ = db

	mux := makeRouter()
	body := make([]byte, 1024)

	b.SetBytes(1024)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		benchPUT(b, mux, "single-key", body)
	}
}
