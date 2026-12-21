package tests

// bench_crypto_test.go
//
// What it measures:
//   EncryptGCM and DecryptGCM at four payload sizes.
//   This isolates the AES-GCM cost from bbolt, JSON, and HTTP.
//
// What can mislead you:
//   - AES-NI is enabled on most x86 CPUs; results will be faster than on ARM
//     or VMs without AES-NI.
//   - The Go GC can pause mid-benchmark; -benchmem shows allocation pressure.
//   - b.ResetTimer() excludes AAD and key setup from the measurement, which
//     is realistic (key setup is amortised in production).
//
// Run:
//   go test ./tests/... -run='^$' -bench='^BenchmarkCrypto' -benchmem -count=5

import (
	"testing"

	"Heimdall/utils"
)

var cryptoKey = []byte("12345678901234567890123456789012") // 32-byte AES-256 key
var sink []byte                                            // prevent optimiser from eliding results

func benchmarkEncrypt(b *testing.B, size int) {
	b.Helper()
	plaintext := make([]byte, size)
	aad := utils.BuildAAD("bench-key", benchTime, 1, "data")
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ct, err := utils.EncryptGCM(plaintext, cryptoKey, aad)
		if err != nil {
			b.Fatal(err)
		}
		sink = ct
	}
}

func benchmarkDecrypt(b *testing.B, size int) {
	b.Helper()
	plaintext := make([]byte, size)
	aad := utils.BuildAAD("bench-key", benchTime, 1, "data")
	ct, err := utils.EncryptGCM(plaintext, cryptoKey, aad)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pt, err := utils.DecryptGCM(ct, cryptoKey, aad)
		if err != nil {
			b.Fatal(err)
		}
		sink = pt
	}
}

func BenchmarkCrypto_Encrypt_100B(b *testing.B)   { benchmarkEncrypt(b, 100) }
func BenchmarkCrypto_Encrypt_1KB(b *testing.B)    { benchmarkEncrypt(b, 1024) }
func BenchmarkCrypto_Encrypt_10KB(b *testing.B)   { benchmarkEncrypt(b, 10*1024) }
func BenchmarkCrypto_Encrypt_64KB(b *testing.B)   { benchmarkEncrypt(b, 64*1024) }

func BenchmarkCrypto_Decrypt_100B(b *testing.B)   { benchmarkDecrypt(b, 100) }
func BenchmarkCrypto_Decrypt_1KB(b *testing.B)    { benchmarkDecrypt(b, 1024) }
func BenchmarkCrypto_Decrypt_10KB(b *testing.B)   { benchmarkDecrypt(b, 10*1024) }
func BenchmarkCrypto_Decrypt_64KB(b *testing.B)   { benchmarkDecrypt(b, 64*1024) }
