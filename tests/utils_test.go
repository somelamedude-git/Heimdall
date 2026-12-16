package tests

import (
	"bytes"
	"testing"
	"time"

	"Heimdall/utils"
)

// validKey is exactly 32 bytes, required for AES-256.
var validKey = []byte("12345678901234567890123456789012")

// --- EncryptGCM ---

func TestEncryptGCM_ReturnsNonEmptyOutput(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("hello"), validKey, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ct) == 0 {
		t.Fatal("expected non-empty ciphertext")
	}
}

func TestEncryptGCM_DifferentNonceEachCall(t *testing.T) {
	ct1, err := utils.EncryptGCM([]byte("secret"), validKey, nil)
	if err != nil {
		t.Fatalf("first encrypt: %v", err)
	}
	ct2, err := utils.EncryptGCM([]byte("secret"), validKey, nil)
	if err != nil {
		t.Fatalf("second encrypt: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two encryptions of the same plaintext produced identical ciphertext (nonce reuse)")
	}
}

func TestEncryptGCM_InvalidKeyLength(t *testing.T) {
	_, err := utils.EncryptGCM([]byte("data"), []byte("shortkey"), nil)
	if err == nil {
		t.Fatal("expected error for invalid key length, got nil")
	}
}

func TestEncryptGCM_EmptyPlaintext(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte{}, validKey, nil)
	if err != nil {
		t.Fatalf("unexpected error encrypting empty plaintext: %v", err)
	}
	if len(ct) == 0 {
		t.Fatal("expected non-empty ciphertext for empty plaintext")
	}
}

func TestEncryptGCM_WithAAD_ProducesOutput(t *testing.T) {
	aad := utils.BuildAAD("mykey", time.Unix(1700000000, 0), 1, "data")
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, aad)
	if err != nil {
		t.Fatalf("unexpected error with AAD: %v", err)
	}
	if len(ct) == 0 {
		t.Fatal("expected non-empty ciphertext when using AAD")
	}
}

func TestEncryptGCM_SameDataDifferentAAD_ProducesDifferentTags(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	aad1 := utils.BuildAAD("key", ts, 1, "data")
	aad2 := utils.BuildAAD("key", ts, 2, "data")
	ct1, err := utils.EncryptGCM([]byte("data"), validKey, aad1)
	if err != nil {
		t.Fatalf("encrypt aad1: %v", err)
	}
	ct2, err := utils.EncryptGCM([]byte("data"), validKey, aad2)
	if err != nil {
		t.Fatalf("encrypt aad2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("different AAD produced identical ciphertext blobs")
	}
}

// --- DecryptGCM ---

func TestDecryptGCM_RoundTrip(t *testing.T) {
	plaintext := []byte("my secret value")
	ct, err := utils.EncryptGCM(plaintext, validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := utils.DecryptGCM(ct, validKey, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

func TestDecryptGCM_RoundTrip_WithAAD(t *testing.T) {
	plaintext := []byte("my secret value")
	aad := utils.BuildAAD("mykey", time.Unix(1700000000, 0), 1, "data")
	ct, err := utils.EncryptGCM(plaintext, validKey, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := utils.DecryptGCM(ct, validKey, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

func TestDecryptGCM_WrongAAD_Fails(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	aad := utils.BuildAAD("key", ts, 1, "data")
	wrongAAD := utils.BuildAAD("key", ts, 2, "data")
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = utils.DecryptGCM(ct, validKey, wrongAAD)
	if err == nil {
		t.Fatal("expected authentication failure when AAD differs, got nil")
	}
}

func TestDecryptGCM_AADPresentOnEncrypt_NilOnDecrypt_Fails(t *testing.T) {
	aad := utils.BuildAAD("key", time.Unix(1700000000, 0), 1, "data")
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = utils.DecryptGCM(ct, validKey, nil)
	if err == nil {
		t.Fatal("expected failure when decrypting without AAD that was used during encryption")
	}
}

func TestDecryptGCM_NilAADOnEncrypt_AADOnDecrypt_Fails(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	aad := utils.BuildAAD("key", time.Unix(1700000000, 0), 1, "data")
	_, err = utils.DecryptGCM(ct, validKey, aad)
	if err == nil {
		t.Fatal("expected failure when decrypting with AAD that was absent during encryption")
	}
}

func TestDecryptGCM_WrongKey(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	wrongKey := []byte("99999999999999999999999999999999")
	_, err = utils.DecryptGCM(ct, wrongKey, nil)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key, got nil")
	}
}

func TestDecryptGCM_TamperedCiphertext(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("secret"), validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	ct[len(ct)-1] ^= 0xFF
	_, err = utils.DecryptGCM(ct, validKey, nil)
	if err == nil {
		t.Fatal("expected authentication error for tampered ciphertext, got nil")
	}
}

func TestDecryptGCM_TooShortCiphertext(t *testing.T) {
	_, err := utils.DecryptGCM([]byte("short"), validKey, nil)
	if err == nil {
		t.Fatal("expected error for too-short ciphertext, got nil")
	}
}

func TestDecryptGCM_EmptyCiphertext(t *testing.T) {
	_, err := utils.DecryptGCM([]byte{}, validKey, nil)
	if err == nil {
		t.Fatal("expected error for empty ciphertext, got nil")
	}
}

func TestDecryptGCM_InvalidKeyLength(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("data"), validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = utils.DecryptGCM(ct, []byte("shortkey"), nil)
	if err == nil {
		t.Fatal("expected error for invalid key length, got nil")
	}
}

func TestDecryptGCM_EmptyPlaintextRoundTrip(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte{}, validKey, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := utils.DecryptGCM(ct, validKey, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, []byte{}) {
		t.Fatalf("expected empty plaintext, got %q", got)
	}
}

// --- BuildAAD ---

func TestBuildAAD_ContainsAllFields(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	got := string(utils.BuildAAD("mykey", ts, 3, "data"))
	expected := "heimdall|mykey|1700000000|3|data"
	if got != expected {
		t.Fatalf("expected %q, got %q", expected, got)
	}
}

func TestBuildAAD_DEKLabel(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	got := string(utils.BuildAAD("mykey", ts, 1, "DEK"))
	expected := "heimdall|mykey|1700000000|1|DEK"
	if got != expected {
		t.Fatalf("expected %q, got %q", expected, got)
	}
}

func TestBuildAAD_DifferentLabels_ProduceDifferentAAD(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	a := utils.BuildAAD("key", ts, 1, "DEK")
	b := utils.BuildAAD("key", ts, 1, "data")
	if bytes.Equal(a, b) {
		t.Fatal("different labels produced identical AAD")
	}
}

func TestBuildAAD_DifferentNames_ProduceDifferentAAD(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	a := utils.BuildAAD("keyA", ts, 1, "data")
	b := utils.BuildAAD("keyB", ts, 1, "data")
	if bytes.Equal(a, b) {
		t.Fatal("different names produced identical AAD")
	}
}

func TestBuildAAD_DifferentVersions_ProduceDifferentAAD(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	a := utils.BuildAAD("key", ts, 1, "data")
	b := utils.BuildAAD("key", ts, 2, "data")
	if bytes.Equal(a, b) {
		t.Fatal("different versions produced identical AAD")
	}
}

func TestBuildAAD_DifferentTimestamps_ProduceDifferentAAD(t *testing.T) {
	a := utils.BuildAAD("key", time.Unix(1700000000, 0), 1, "data")
	b := utils.BuildAAD("key", time.Unix(1700000001, 0), 1, "data")
	if bytes.Equal(a, b) {
		t.Fatal("different timestamps produced identical AAD")
	}
}

func TestBuildAAD_RoundTrip_DecryptionSucceeds(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	aad := utils.BuildAAD("mykey", ts, 1, "data")
	ct, err := utils.EncryptGCM([]byte("payload"), validKey, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	aad2 := utils.BuildAAD("mykey", ts, 1, "data")
	got, err := utils.DecryptGCM(ct, validKey, aad2)
	if err != nil {
		t.Fatalf("decrypt with rebuilt AAD: %v", err)
	}
	if string(got) != "payload" {
		t.Fatalf("expected %q, got %q", "payload", got)
	}
}

func TestBuildAAD_DEKAndDataLabels_NonInterchangeable(t *testing.T) {
	// A ciphertext encrypted under the "DEK" label must not decrypt under the
	// "data" label and vice-versa.
	ts := time.Unix(1700000000, 0)
	dekAAD := utils.BuildAAD("key", ts, 1, "DEK")
	dataAAD := utils.BuildAAD("key", ts, 1, "data")

	ct, err := utils.EncryptGCM([]byte("secret"), validKey, dekAAD)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = utils.DecryptGCM(ct, validKey, dataAAD)
	if err == nil {
		t.Fatal("expected failure decrypting DEK-label ciphertext with data-label AAD")
	}
}

// --- GenerateRandom ---

func TestGenerateRandom_CorrectLength(t *testing.T) {
	for _, n := range []int{1, 16, 32, 64} {
		b := utils.GenerateRandom(n)
		if len(b) != n {
			t.Errorf("GenerateRandom(%d): got length %d", n, len(b))
		}
	}
}

func TestGenerateRandom_ProducesUniqueValues(t *testing.T) {
	a := utils.GenerateRandom(32)
	b := utils.GenerateRandom(32)
	if bytes.Equal(a, b) {
		t.Fatal("GenerateRandom returned identical values on two calls")
	}
}

func TestGenerateRandom_OnlyCharsetBytes(t *testing.T) {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789*&!@#$%^&&*()_+-=~`"
	allowed := make(map[byte]bool, len(charset))
	for i := 0; i < len(charset); i++ {
		allowed[charset[i]] = true
	}
	b := utils.GenerateRandom(256)
	for i, ch := range b {
		if !allowed[ch] {
			t.Fatalf("GenerateRandom produced unexpected byte %q at index %d", ch, i)
		}
	}
}

func TestGenerateRandom_ZeroLength(t *testing.T) {
	b := utils.GenerateRandom(0)
	if len(b) != 0 {
		t.Fatalf("expected empty slice for length 0, got %d bytes", len(b))
	}
}
