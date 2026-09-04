package crypto_test

import (
	"testing"
	"time"

	"github.com/Swatantra-66/aegis/internal/crypto"
)

func TestHashAndVerifyPassword(t *testing.T) {
	password := "SecureP@ssw0rd!2026"

	hash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	if hash == "" {
		t.Fatal("Expected non-empty hash string")
	}

	match, err := crypto.VerifyPassword(hash, password)
	if err != nil {
		t.Fatalf("VerifyPassword failed: %v", err)
	}
	if !match {
		t.Fatal("Expected password verification to return true")
	}

	wrongMatch, _ := crypto.VerifyPassword(hash, "WrongPassword!123")
	if wrongMatch {
		t.Fatal("Expected wrong password verification to return false")
	}
}

func TestEncryptAndDecryptMFA(t *testing.T) {
	secretKey := "super_secret_mfa_encryption_key_32bytes!"
	plaintext := "JBSWY3DPEHPK3PXP"

	encrypted, err := crypto.Encrypt(plaintext, secretKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := crypto.Decrypt(encrypted, secretKey)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if decrypted != plaintext {
		t.Fatalf("Decrypted text %q does not match original plaintext %q", decrypted, plaintext)
	}
}

func TestGenerateAuditChecksum(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	checksum1 := crypto.GenerateAuditChecksum("USER_LOGIN", "usr_123", "res_456", now, "")
	if len(checksum1) != 64 {
		t.Fatalf("Expected 64-char hex SHA256 checksum, got %d chars", len(checksum1))
	}

	checksum2 := crypto.GenerateAuditChecksum("USER_LOGOUT", "usr_123", "res_456", now, checksum1)
	if checksum1 == checksum2 {
		t.Fatal("Chained checksum must be distinct from previous checksum")
	}
}
