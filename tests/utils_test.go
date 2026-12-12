package tests

import (
	"bytes"
	"testing"

	"Heimdall/utils"
)

// validKey is exactly 32 bytes, required for AES-256.
var validKey = []byte("12345678901234567890123456789012")

// --- EncryptGCM ---

func TestEncryptGCM_ReturnsNonEmptyOutput(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("hello"), validKey)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ct) == 0 {
		t.Fatal("expected non-empty ciphertext")
	}
}

func TestEncryptGCM_DifferentNonceEachCall(t *testing.T) {
	// Two encryptions of the same plaintext must produce different ciphertexts
	// because a fresh random nonce is generated each time.
	ct1, err := utils.EncryptGCM([]byte("secret"), validKey)
	if err != nil {
		t.Fatalf("first encrypt: %v", err)
	}
	ct2, err := utils.EncryptGCM([]byte("secret"), validKey)
	if err != nil {
		t.Fatalf("second encrypt: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two encryptions of the same plaintext produced identical ciphertext (nonce reuse)")
	}
}

func TestEncryptGCM_InvalidKeyLength(t *testing.T) {
	// AES requires 16, 24, or 32-byte keys. 8 bytes must return an error.
	_, err := utils.EncryptGCM([]byte("data"), []byte("shortkey"))
	if err == nil {
		t.Fatal("expected error for invalid key length, got nil")
	}
}

func TestEncryptGCM_EmptyPlaintext(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte{}, validKey)
	if err != nil {
		t.Fatalf("unexpected error encrypting empty plaintext: %v", err)
	}
	// Should still produce nonce + GCM tag even for empty input.
	if len(ct) == 0 {
		t.Fatal("expected non-empty ciphertext for empty plaintext")
	}
}

// --- DecryptGCM ---

func TestDecryptGCM_RoundTrip(t *testing.T) {
	plaintext := []byte("my secret value")
	ct, err := utils.EncryptGCM(plaintext, validKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := utils.DecryptGCM(ct, validKey)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

func TestDecryptGCM_WrongKey(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("secret"), validKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	wrongKey := []byte("99999999999999999999999999999999")
	_, err = utils.DecryptGCM(ct, wrongKey)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key, got nil")
	}
}

func TestDecryptGCM_TamperedCiphertext(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("secret"), validKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	// Flip the last byte to simulate tampering.
	ct[len(ct)-1] ^= 0xFF
	_, err = utils.DecryptGCM(ct, validKey)
	if err == nil {
		t.Fatal("expected authentication error for tampered ciphertext, got nil")
	}
}

func TestDecryptGCM_TooShortCiphertext(t *testing.T) {
	// Anything shorter than the nonce size (12 bytes for GCM) must error.
	_, err := utils.DecryptGCM([]byte("short"), validKey)
	if err == nil {
		t.Fatal("expected error for too-short ciphertext, got nil")
	}
}

func TestDecryptGCM_EmptyCiphertext(t *testing.T) {
	_, err := utils.DecryptGCM([]byte{}, validKey)
	if err == nil {
		t.Fatal("expected error for empty ciphertext, got nil")
	}
}

func TestDecryptGCM_InvalidKeyLength(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte("data"), validKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = utils.DecryptGCM(ct, []byte("shortkey"))
	if err == nil {
		t.Fatal("expected error for invalid key length, got nil")
	}
}

func TestDecryptGCM_EmptyPlaintextRoundTrip(t *testing.T) {
	ct, err := utils.EncryptGCM([]byte{}, validKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := utils.DecryptGCM(ct, validKey)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, []byte{}) {
		t.Fatalf("expected empty plaintext, got %q", got)
	}
}
