package ha

import (
	"bytes"
	"testing"
	"time"
)

func TestKeysSealOpenAndAuth(t *testing.T) {
	keys, err := DeriveKeys("super-secret-ha-key-32-bytes-long")
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}
	if _, err := DeriveKeys("short"); err == nil {
		t.Fatal("expected error for short secret")
	}

	now := time.Unix(1700000000, 0)
	body := []byte("sealed-ha-payload")
	ts, sig := keys.Sign(now, "POST", "/api/ha/sync", body)
	if !keys.Verify(now.Add(30*time.Second), "POST", "/api/ha/sync", ts, sig, body) {
		t.Fatal("expected valid signature within clock skew")
	}
	if keys.Verify(now.Add(MaxClockSkew+time.Second), "POST", "/api/ha/sync", ts, sig, body) {
		t.Fatal("expected expired signature to fail")
	}
	if keys.Verify(now, "POST", "/api/ha/check", ts, sig, body) {
		t.Fatal("expected signature bound to path to fail for different path")
	}
	if keys.Verify(now, "POST", "/api/ha/sync", ts, sig, []byte("tampered-payload")) {
		t.Fatal("expected signature bound to body to fail for modified body")
	}

	want := Bundle{
		Version:  1,
		SentAt:   now.Unix(),
		Seq:      7,
		Database: bytes.Repeat([]byte("sqlite-bytes"), 128),
		TLSCert:  []byte("CERT"),
		TLSKey:   []byte("KEY"),
	}
	want.Hash = want.ComputeHash()

	sealed, err := keys.Seal(&want)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	var got Bundle
	if err := keys.Open(sealed, &got); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.Seq != want.Seq || got.Hash != want.Hash || !bytes.Equal(got.Database, want.Database) {
		t.Fatalf("decoded mismatch: %+v", got)
	}

	// Tampering or wrong key must fail authentication.
	sealed[len(sealed)/2] ^= 0x01
	if err := keys.Open(sealed, &got); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
	other, _ := DeriveKeys("another-secret-ha-key-32-bytes!!")
	sealed2, _ := keys.Seal(&want)
	if err := other.Open(sealed2, &got); err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}
