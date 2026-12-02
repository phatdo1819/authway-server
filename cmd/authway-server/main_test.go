package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"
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
