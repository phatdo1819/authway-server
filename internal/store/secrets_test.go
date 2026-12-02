package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var (
	testKey  = bytes.Repeat([]byte{7}, SecretsKeySize)
	otherKey = bytes.Repeat([]byte{8}, SecretsKeySize)
)

// the secrets that fill writes, each one known
type filled struct {
	admin, user, server, peer int64
}

func fill(t *testing.T, s *Store) filled {
	t.Helper()
	var ids filled
	err := s.Tx(func(tx *Tx) error {
		admin := &Admin{Username: "root", PasswordHash: "hash", TOTPSecret: "ADMINTOTPSECRET"}
		if err := tx.CreateAdmin(admin); err != nil {
			return err
		}
		user := &User{Username: "alice", TOTPSecret: "USERTOTPSECRET"}
		if err := tx.CreateUser(user); err != nil {
			return err
		}
		// a user without an authenticator: nothing to encrypt
		if err := tx.CreateUser(&User{Username: "bob"}); err != nil {
			return err
		}
		server := &Server{Name: "Office", Interface: "wg0", ListenPort: 51820, PublicHost: "vpn.example.com",
			PrivateKey: "SERVERPRIVATEKEY=", Network: "10.8.0.0/24", AuthMode: AuthPassword, LockEndpoint: LockStrict}
		if err := tx.CreateServer(server); err != nil {
			return err
		}
		peer := &Peer{ServerID: server.ID, Name: "laptop", Address: "10.8.0.2", PrivateKey: "PEERPRIVATEKEY=",
			PublicKey: "PEERPUBLICKEY=", PresharedKey: "PRESHAREDKEY="}
		if err := tx.CreatePeer(peer); err != nil {
			return err
		}
		ids = filled{admin.ID, user.ID, server.ID, peer.ID}
		return tx.SetMeta("directory", `{"bind_password":"DIRECTORYPASSWORD"}`)
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// raw is the value of a column as the database has it
func raw(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	var value string
	if err := s.db.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

// rawSecrets are the secrets of fill as the database has them
func rawSecrets(t *testing.T, s *Store, ids filled) map[string]string {
	t.Helper()
	return map[string]string{
		"ADMINTOTPSECRET":    raw(t, s, "SELECT totp_secret FROM admins WHERE id = ?", ids.admin),
		"USERTOTPSECRET":     raw(t, s, "SELECT totp_secret FROM users WHERE id = ?", ids.user),
		"SERVERPRIVATEKEY=":  raw(t, s, "SELECT private_key FROM servers WHERE id = ?", ids.server),
		"PEERPRIVATEKEY=":    raw(t, s, "SELECT private_key FROM peers WHERE id = ?", ids.peer),
		"PRESHAREDKEY=":      raw(t, s, "SELECT preshared_key FROM peers WHERE id = ?", ids.peer),
		"DIRECTORYPASSWORD":  raw(t, s, "SELECT value FROM meta WHERE key = 'directory'"),
		"bob, no secret":     raw(t, s, "SELECT totp_secret FROM users WHERE username = 'bob'"),
		"the public key":     raw(t, s, "SELECT public_key FROM peers WHERE id = ?", ids.peer),
		"the password hash":  raw(t, s, "SELECT password_hash FROM admins WHERE id = ?", ids.admin),
		"the network, clear": raw(t, s, "SELECT network FROM servers WHERE id = ?", ids.server),
	}
}

// checkEncrypted says whether each secret of fill is encrypted in the database, and the rest as it was
func checkEncrypted(t *testing.T, s *Store, ids filled) {
	t.Helper()
	for secret, value := range rawSecrets(t, s, ids) {
		switch secret {
		case "bob, no secret":
			if value != "" {
				t.Errorf("an empty secret: %q", value)
			}
		case "the public key", "the password hash", "the network, clear":
			if strings.HasPrefix(value, sealedPrefix) {
				t.Errorf("%s is encrypted: %q", secret, value)
			}
		default:
			if !strings.HasPrefix(value, sealedPrefix) || strings.Contains(value, secret) || strings.Contains(value, "DIRECTORY") {
				t.Errorf("%s in the database: %q", secret, value)
			}
		}
	}
}

// checkRead says whether the store gives each secret of fill as it was written
func checkRead(t *testing.T, s *Store, ids filled) {
	t.Helper()
	admin, err := s.Q().Admin(ids.admin)
	if err != nil || admin.TOTPSecret != "ADMINTOTPSECRET" {
		t.Errorf("admin: %+v %v", admin, err)
	}
	users, err := s.Q().Users()
	if err != nil || len(users) != 2 || users[0].TOTPSecret != "USERTOTPSECRET" || users[1].TOTPSecret != "" {
		t.Errorf("users: %+v %v", users, err)
	}
	servers, err := s.Q().Servers()
	if err != nil || len(servers) != 1 || servers[0].PrivateKey != "SERVERPRIVATEKEY=" {
		t.Errorf("servers: %+v %v", servers, err)
	}
	err = s.Tx(func(tx *Tx) error {
		peer, err := tx.Peer(ids.peer)
		if err != nil {
			return err
		}
		if peer.PrivateKey != "PEERPRIVATEKEY=" || peer.PresharedKey != "PRESHAREDKEY=" || peer.PublicKey != "PEERPUBLICKEY=" {
			t.Errorf("peer: %+v", peer)
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
	if directory, err := s.Q().Meta("directory"); err != nil || directory != `{"bind_password":"DIRECTORYPASSWORD"}` {
		t.Errorf("directory: %q %v", directory, err)
	}
}

// With a key, the secrets are encrypted as they're written, and decrypted as they're read; the rest stays as it is.
// The database then opens only with the same key.
func TestSecretsEncrypted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authway.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := s.UseSecretsKey(testKey); err != nil || count != 0 || !s.SecretsEncrypted() {
		t.Fatalf("key: %d %v", count, err)
	}
	ids := fill(t, s)
	checkEncrypted(t, s, ids)
	checkRead(t, s, ids)
	// written again: encrypted again, with a nonce of its own
	before := raw(t, s, "SELECT totp_secret FROM admins WHERE id = ?", ids.admin)
	if err := s.Q().SetAdminTOTP(ids.admin, "NEWADMINSECRET", 1); err != nil {
		t.Fatal(err)
	}
	after := raw(t, s, "SELECT totp_secret FROM admins WHERE id = ?", ids.admin)
	if after == before || !strings.HasPrefix(after, sealedPrefix) {
		t.Errorf("written again: %q", after)
	}
	if admin, _ := s.Q().Admin(ids.admin); admin.TOTPSecret != "NEWADMINSECRET" {
		t.Errorf("admin: %q", admin.TOTPSecret)
	}
	// removed: empty, as before
	if err := s.Q().SetAdminTOTP(ids.admin, "", 2); err != nil {
		t.Fatal(err)
	}
	if value := raw(t, s, "SELECT totp_secret FROM admins WHERE id = ?", ids.admin); value != "" {
		t.Errorf("removed: %q", value)
	}
	s.Close()

	for _, test := range []struct {
		key  []byte
		want error
	}{{nil, ErrSecretsKeyMissing}, {otherKey, ErrSecretsKeyWrong}} {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UseSecretsKey(test.key); !errors.Is(err, test.want) {
			t.Errorf("key %v: %v, want %v", test.key != nil, err, test.want)
		}
		s.Close()
	}
	if _, err := newSecrets([]byte("short")); err == nil {
		t.Error("a key of 5 bytes")
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if count, err := s.UseSecretsKey(testKey); err != nil || count != 0 {
		t.Fatalf("the same key: %d %v", count, err)
	}
	if peers, err := s.Q().Peers(0); err != nil || peers[0].PrivateKey != "PEERPRIVATEKEY=" {
		t.Errorf("peers: %+v %v", peers, err)
	}
	// a value moved to another column doesn't decrypt
	if _, err := s.db.Exec("UPDATE servers SET private_key = (SELECT private_key FROM peers)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Q().Servers(); err == nil || !strings.Contains(err.Error(), "servers.private_key") {
		t.Errorf("a value of another column: %v", err)
	}
}

// A database whose secrets aren't encrypted gets them encrypted at the first start with a key, and the copies of it
// made before are noted: they keep the secrets unencrypted until they're deleted.
func TestSecretsEncryptedLater(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authway.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := s.UseSecretsKey(nil); err != nil || count != 0 || s.SecretsEncrypted() {
		t.Fatalf("without a key: %d %v", count, err)
	}
	ids := fill(t, s)
	if secrets := rawSecrets(t, s, ids); secrets["PEERPRIVATEKEY="] != "PEERPRIVATEKEY=" {
		t.Fatalf("without a key: %v", secrets)
	}
	// a copy of install.sh before an upgrade, and a folder without a copy
	for _, folder := range []string{"pre-upgrade-20261201-101500", "tls"} {
		if err := os.Mkdir(filepath.Join(dir, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("VACUUM INTO ?", filepath.Join(dir, "pre-upgrade-20261201-101500", "authway.db")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := s.UseSecretsKey(testKey); err != nil || count != 6 {
		t.Fatalf("the first start with a key: %d %v", count, err)
	}
	checkEncrypted(t, s, ids)
	checkRead(t, s, ids)
	// nothing unencrypted left in the files either: not in the pages of before, nor in the free space of the pages
	for _, file := range []string{path, path + "-wal"} {
		data, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		for _, secret := range []string{"ADMINTOTPSECRET", "USERTOTPSECRET", "SERVERPRIVATEKEY=", "PEERPRIVATEKEY=", "PRESHAREDKEY=", "DIRECTORYPASSWORD"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s still in %s", secret, filepath.Base(file))
			}
		}
	}
	if copies := s.PlainCopies(); !slices.Equal(copies, []string{"pre-upgrade-20261201-101500"}) {
		t.Errorf("copies: %v", copies)
	}
	// a copy made now has its secrets encrypted
	if _, err := s.db.Exec("VACUUM INTO ?", filepath.Join(dir, "copy-after.db")); err != nil {
		t.Fatal(err)
	}
	if !encryptedCopy(filepath.Join(dir, "copy-after.db")) || encryptedCopy(filepath.Join(dir, "pre-upgrade-20261201-101500", "authway.db")) {
		t.Error("which copies are encrypted")
	}
	s.Close()

	// deleted: no copy to warn about. The next start encrypts nothing more
	if err := os.RemoveAll(filepath.Join(dir, "pre-upgrade-20261201-101500")); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if count, err := s.UseSecretsKey(testKey); err != nil || count != 0 {
		t.Fatalf("the next start: %d %v", count, err)
	}
	if copies := s.PlainCopies(); len(copies) != 0 {
		t.Errorf("copies after the deletion: %v", copies)
	}
}

// A database encrypted without its rewrite, by a start that stopped before it, is rewritten at the next start: the
// values of before leave the file then.
func TestSecretsRewrittenLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authway.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseSecretsKey(testKey); err != nil {
		t.Fatal(err)
	}
	ids := fill(t, s)
	// a value of before, left in the free space of a page, and no rewrite noted
	for _, query := range []string{"UPDATE users SET full_name = 'LEFTOVERSECRET1234' WHERE id = ?", "UPDATE users SET full_name = '' WHERE id = ?"} {
		if _, err := s.db.Exec(query, ids.user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("DELETE FROM meta WHERE key = ?", metaSecretsRewritten); err != nil {
		t.Fatal(err)
	}
	s.Close()
	inFiles := func() bool {
		for _, file := range []string{path, path + "-wal"} {
			if data, _ := os.ReadFile(file); bytes.Contains(data, []byte("LEFTOVERSECRET1234")) {
				return true
			}
		}
		return false
	}
	if !inFiles() {
		t.Fatal("the value of before isn't in the files: nothing to test")
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if count, err := s.UseSecretsKey(testKey); err != nil || count != 0 {
		t.Fatalf("the next start: %d %v", count, err)
	}
	if inFiles() {
		t.Error("the value of before is still in the files")
	}
	if rewritten, _ := s.Q().Meta(metaSecretsRewritten); rewritten == "" {
		t.Error("the rewrite isn't noted")
	}
	checkRead(t, s, ids)
}

// Schema 15: a database of before is copied first, and that copy keeps the secrets unencrypted.
func TestSecretsAfterSchemaChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authway.db")
	olderDatabase(t, path, 14)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Migrated.To != 15 || Schema() != 15 {
		t.Fatalf("migrated: %+v, schema %d", s.Migrated, Schema())
	}
	if _, err := s.UseSecretsKey(testKey); err != nil {
		t.Fatal(err)
	}
	copies := s.PlainCopies()
	if len(copies) != 1 || copies[0] != filepath.Base(filepath.Dir(s.Migrated.Copy)) {
		t.Errorf("copies: %v, the one of the schema change: %s", copies, s.Migrated.Copy)
	}
}
