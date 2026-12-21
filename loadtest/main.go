// loadtest/main.go
//
// End-to-end load test against a running Heimdall server.
//
// Prerequisites:
//   1. Start Heimdall: go run . (from the project root, with a .env containing KEK)
//   2. Run: go run ./loadtest [flags]
//
// Scenarios (controlled by -scenario flag):
//   write-many   — write-only, each request to a different name
//   write-one    — write-only, all requests to one name (bucket contention)
//   read-heavy   — 95% GET, 5% PUT
//
// Concurrency levels: set with -concurrency (try 1, 8, 32, 128)
//
// Output: requests/sec, p50/p95/p99 latency printed to stdout.
//
// pprof:
//   The server exposes pprof on :6060. While this load test runs:
//     go tool pprof http://localhost:6060/debug/pprof/profile?seconds=30
//     go tool pprof http://localhost:6060/debug/pprof/heap
//   Then: (pprof) top20   (pprof) web

package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var (
	addr        = flag.String("addr", "http://127.0.0.1:8080", "Heimdall server address")
	scenario    = flag.String("scenario", "write-many", "write-many | write-one | read-heavy")
	concurrency = flag.Int("concurrency", 8, "number of concurrent workers")
	duration    = flag.Duration("duration", 15*time.Second, "how long to run")
	payloadSize = flag.Int("payload", 256, "PUT body size in bytes")
)

func main() {
	flag.Parse()

	payload := make([]byte, *payloadSize)
	for i := range payload {
		payload[i] = 'x'
	}

	fmt.Printf("scenario=%-12s concurrency=%-4d duration=%s payload=%dB\n",
		*scenario, *concurrency, *duration, *payloadSize)

	var (
		total    int64
		errors   int64
		latsMu   sync.Mutex
		lats     []time.Duration
	)

	worker := func(wg *sync.WaitGroup, stop <-chan struct{}) {
		defer wg.Done()
		client := &http.Client{Timeout: 10 * time.Second}
		localID := rand.Int63()
		seq := 0
		for {
			select {
			case <-stop:
				return
			default:
			}

			var method, url string
			var body io.Reader

			switch *scenario {
			case "write-one":
				method = http.MethodPost
				url = *addr + "/put/loadtest-single"
				body = bytes.NewReader(payload)
			case "read-heavy":
				// 95% GET, 5% PUT
				if rand.Float64() < 0.05 {
					method = http.MethodPost
					url = fmt.Sprintf("%s/put/loadtest-%d-%d", *addr, localID, seq)
					body = bytes.NewReader(payload)
					seq++
				} else {
					method = http.MethodGet
					url = fmt.Sprintf("%s/get/loadtest-%d-%d", *addr, localID, seq)
					if seq == 0 {
						// Nothing written yet — do a write instead.
						method = http.MethodPost
						url = fmt.Sprintf("%s/put/loadtest-%d-0", *addr, localID)
						body = bytes.NewReader(payload)
						seq++
					}
				}
			default: // write-many
				method = http.MethodPost
				url = fmt.Sprintf("%s/put/loadtest-%d-%d", *addr, localID, seq)
				body = bytes.NewReader(payload)
				seq++
			}

			req, err := http.NewRequest(method, url, body)
			if err != nil {
				atomic.AddInt64(&errors, 1)
				continue
			}

			start := time.Now()
			resp, err := client.Do(req)
			elapsed := time.Since(start)

			if err != nil || (resp.StatusCode >= 500) {
				atomic.AddInt64(&errors, 1)
				if resp != nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				continue
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			atomic.AddInt64(&total, 1)
			latsMu.Lock()
			lats = append(lats, elapsed)
			latsMu.Unlock()
		}
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go worker(&wg, stop)
	}

	time.Sleep(*duration)
	close(stop)
	wg.Wait()

	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })

	n := len(lats)
	if n == 0 {
		log.Fatal("no successful requests recorded")
	}

	p := func(pct float64) time.Duration {
		idx := int(float64(n)*pct/100) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return lats[idx]
	}

	rps := float64(total) / duration.Seconds()
	fmt.Printf("requests=%d errors=%d rps=%.1f\n", total, errors, rps)
	fmt.Printf("p50=%-10s p95=%-10s p99=%s\n", p(50), p(95), p(99))
}
