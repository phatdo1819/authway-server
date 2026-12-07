package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phatdo1819/authway-server/internal/secret"
	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/totp"
)

// AUTHWAY_SECRETS_KEY: empty for none, else 32 bytes in base64. The server reads it once: the commands it starts don't
// get it.
func TestSecretsKey(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	text := base64.StdEncoding.EncodeToString(key)
	if got, err := secretsKey(" " + text + "\n"); err != nil || !bytes.Equal(got, key) {
		t.Errorf("a key: %v %v", got, err)
	}
	if got, err := secretsKey(""); err != nil || got != nil {
		t.Errorf("none: %v %v", got, err)
	}
	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString(key[:16])} {
		if _, err := secretsKey(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}

	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", "")
	t.Setenv("AUTHWAY_SECRETS_KEY", text)
	c, _, err := parseConfig(nil)
	if err != nil || !bytes.Equal(c.secretsKey, key) {
		t.Fatalf("config: %v %v", c.secretsKey, err)
	}
	if _, set := os.LookupEnv("AUTHWAY_SECRETS_KEY"); set {
		t.Error("still in the environment")
	}
	t.Setenv("AUTHWAY_SECRETS_KEY", "short")
	if _, _, err := parseConfig(nil); err == nil {
		t.Error("a wrong key taken")
	}
}

// AUTHWAY_SECRETS_KEY_FILE names a file with the key, a Docker secret say: the key is then neither in docker inspect
// nor in the environment of the process. A file that doesn't hold a key stops the start, an empty one too: the
// secrets would stay unencrypted without a word.
func TestSecretsKeyFile(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	text := base64.StdEncoding.EncodeToString(key)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("AUTHWAY_SECRETS_KEY", "")
	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", write("key", text+"\n"))
	c, _, err := parseConfig(nil)
	if err != nil || !bytes.Equal(c.secretsKey, key) {
		t.Fatalf("from the file: %v %v", c.secretsKey, err)
	}
	for _, bad := range []struct{ name, content string }{
		{"empty", "\n"}, {"short", "c2hvcnQ=\n"}, {"text", "not a key\n"}, {"large", strings.Repeat("A", maxSecretsKeyFile+10)},
	} {
		t.Setenv("AUTHWAY_SECRETS_KEY_FILE", write(bad.name, bad.content))
		if _, _, err := parseConfig(nil); err == nil || !strings.Contains(err.Error(), "AUTHWAY_SECRETS_KEY_FILE") {
			t.Errorf("%s: %v", bad.name, err)
		}
	}
	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", filepath.Join(dir, "missing"))
	if _, _, err := parseConfig(nil); err == nil {
		t.Error("a missing file taken")
	}
	// both: which one is meant isn't clear
	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", write("key", text))
	t.Setenv("AUTHWAY_SECRETS_KEY", text)
	if _, _, err := parseConfig(nil); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("both: %v", err)
	}
}

// reset-admin-password and reset-admin-mfa, for an administrator locked out: they read the key of the secrets as the
// server does, refuse a wrong one, and change only the administrator named, or the first Administrator.
func TestResetAdmin(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{5}, 32)
	db, err := store.Open(filepath.Join(dir, "authway.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UseSecretsKey(key); err != nil {
		t.Fatal(err)
	}
	hash, err := secret.HashPassword("Old password 123")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"boss", "other"} {
		admin := &store.Admin{Username: name, PasswordHash: hash, Role: store.RoleAdmin, TOTPSecret: totp.NewSecret(), CreatedAt: 1}
		if err := db.Q().CreateAdmin(admin); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	read := func(name string) *store.Admin {
		t.Helper()
		db, err := store.Open(filepath.Join(dir, "authway.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.UseSecretsKey(key); err != nil {
			t.Fatal(err)
		}
		admin, err := db.Q().AdminByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return admin
	}

	text := base64.StdEncoding.EncodeToString(key)
	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", "")
	t.Setenv("AUTHWAY_SECRETS_KEY", "")
	if code := resetAdmin("reset-admin-mfa", []string{"-data", dir}); code != 1 {
		t.Errorf("without the key: %d", code)
	}
	t.Setenv("AUTHWAY_SECRETS_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32)))
	if code := resetAdmin("reset-admin-mfa", []string{"-data", dir}); code != 1 {
		t.Errorf("with a wrong key: %d", code)
	}
	t.Setenv("AUTHWAY_SECRETS_KEY", text)
	if code := resetAdmin("reset-admin-mfa", []string{"-data", dir, "nobody"}); code != 1 {
		t.Errorf("an unknown administrator: %d", code)
	}
	if read("boss").TOTPSecret == "" || read("other").TOTPSecret == "" {
		t.Fatal("changed by a refused command")
	}
	if code := resetAdmin("reset-admin-mfa", []string{"-data", dir}); code != 0 {
		t.Fatalf("reset-admin-mfa: %d", code)
	}
	if read("boss").TOTPSecret != "" || read("other").TOTPSecret == "" {
		t.Error("not the authenticator of the first Administrator alone")
	}

	// the key from a file, and the administrator named in any case
	keyFile := filepath.Join(dir, "secrets-key")
	if err := os.WriteFile(keyFile, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTHWAY_SECRETS_KEY", "")
	t.Setenv("AUTHWAY_SECRETS_KEY_FILE", keyFile)
	if code := resetAdmin("reset-admin-password", []string{"-data", dir, "OTHER"}); code != 0 {
		t.Fatalf("reset-admin-password: %d", code)
	}
	other := read("other")
	if !other.MustChangePassword || secret.VerifyPassword("Old password 123", other.PasswordHash) {
		t.Errorf("the password of other: must change %v", other.MustChangePassword)
	}
	if boss := read("boss"); boss.MustChangePassword || !secret.VerifyPassword("Old password 123", boss.PasswordHash) {
		t.Error("the password of boss changed too")
	}
}

// The health check of the image asks /healthz of the web UI of this host, with its own certificate: 0 only for 200.
func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"status":"ok"}`)
	}))
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// an address of every interface: the check asks 127.0.0.1
	t.Setenv("AUTHWAY_ADMIN_LISTEN", ":"+port)
	t.Setenv("AUTHWAY_ADMIN_TLS", "true")
	if code := healthcheck(); code != 0 {
		t.Errorf("healthy: %d", code)
	}
	status = http.StatusServiceUnavailable
	if code := healthcheck(); code != 1 {
		t.Errorf("unhealthy: %d", code)
	}
	// plain HTTP to an HTTPS server: no answer to read
	status = http.StatusOK
	t.Setenv("AUTHWAY_ADMIN_TLS", "false")
	if code := healthcheck(); code != 1 {
		t.Errorf("the wrong scheme: %d", code)
	}
}
