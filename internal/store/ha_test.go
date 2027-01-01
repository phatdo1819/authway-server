package store

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
)

func TestSnapshotAndReplaceFrom(t *testing.T) {
	key := make([]byte, SecretsKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	src, err := Open(filepath.Join(srcDir, "authway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.UseSecretsKey(key); err != nil {
		t.Fatal(err)
	}
	if err := src.Q().SetMeta("public_host", "ha-vpn.example.com"); err != nil {
		t.Fatal(err)
	}

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	dstDir := t.TempDir()
	dst, err := Open(filepath.Join(dstDir, "authway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.UseSecretsKey(key); err != nil {
		t.Fatal(err)
	}
	if err := dst.ReplaceFrom(snap); err != nil {
		t.Fatalf("ReplaceFrom: %v", err)
	}
	got, err := dst.Q().Meta("public_host")
	if err != nil || got != "ha-vpn.example.com" {
		t.Fatalf("Meta after replace: %q (%v)", got, err)
	}

	// Wrong key must be rejected while preserving existing data.
	otherKey := make([]byte, SecretsKeySize)
	otherKey[0] = key[0] ^ 0xff
	otherDir := t.TempDir()
	other, err := Open(filepath.Join(otherDir, "authway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.UseSecretsKey(otherKey); err != nil {
		t.Fatal(err)
	}
	if err := other.Q().SetMeta("public_host", "keep-me.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := other.ReplaceFrom(snap); !errors.Is(err, ErrSecretsKeyWrong) {
		t.Fatalf("wrong key error: %v, want ErrSecretsKeyWrong", err)
	}
	kept, err := other.Q().Meta("public_host")
	if err != nil || kept != "keep-me.example.com" {
		t.Fatalf("existing data after rejected replace: %q (%v)", kept, err)
	}

	// SealValue / OpenValue protects out-of-DB HA config secrets with the same DB master key.
	sealed := src.SealValue("super-secret-ha-key", "ha_secret")
	if sealed == "super-secret-ha-key" || sealed == "" {
		t.Fatalf("expected sealed value, got %q", sealed)
	}
	opened, err := src.OpenValue(sealed, "ha_secret")
	if err != nil || opened != "super-secret-ha-key" {
		t.Fatalf("OpenValue: %q (%v)", opened, err)
	}
	if _, err := other.OpenValue(sealed, "ha_secret"); err == nil {
		t.Fatal("expected decryption failure with wrong DB key")
	}
}
