package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The secrets of the database: the private keys of the servers and of the peers, their preshared keys, the secrets of
// the authenticators of the users and of the administrators, and the settings of Active Directory with the password
// of its service account. Given a key (UseSecretsKey), the store encrypts them: AES-256-GCM, each value with a nonce
// of its own and the name of its column as additional data, so a value moved to another column doesn't decrypt. An
// encrypted value is "enc1:" then the base64 of the nonce and the ciphertext; an empty value stays empty, so the
// queries that look for one still work. Without a key they stay as they are, until a start with one encrypts them.
// Everything above the store sees them decrypted, the backups too: they have an encryption of their own.

// SecretsKeySize is the size of the key of the secrets: 32 random bytes.
const SecretsKeySize = 32

var (
	// ErrSecretsKeyMissing is a database whose secrets are encrypted, opened without a key.
	ErrSecretsKeyMissing = errors.New("the secrets of the database are encrypted, and no key was given")
	// ErrSecretsKeyWrong is a key that isn't the one the secrets were encrypted with.
	ErrSecretsKeyWrong = errors.New("the key isn't the one the secrets of the database were encrypted with")
)

const (
	sealedPrefix = "enc1:"
	// the meta values of the encryption: the check of the key, the copies of the database made before it, and the
	// rewrite of the database file once they're encrypted
	metaSecretsCheck     = "secrets_key"
	metaPlainCopies      = "secrets_plain_copies"
	metaSecretsRewritten = "secrets_rewritten"
)

// the columns of the secrets, as table.column: the additional data of their encryption too
const (
	columnServerKey     = "servers.private_key"
	columnPeerKey       = "peers.private_key"
	columnPeerPreshared = "peers.preshared_key"
	columnUserTOTP      = "users.totp_secret"
	columnAdminTOTP     = "admins.totp_secret"
)

var secretColumns = []string{columnServerKey, columnPeerKey, columnPeerPreshared, columnUserTOTP, columnAdminTOTP}

// the values of the meta table that hold a secret: the settings of Active Directory, with the password of its service
// account (metaDirectory of core)
var secretMeta = map[string]bool{"directory": true}

type secrets struct {
	aead cipher.AEAD
	// what the meta table keeps to check the key: an HMAC of a known text, with a key of its own
	check string
}

func newSecrets(key []byte) (*secrets, error) {
	if len(key) != SecretsKeySize {
		return nil, fmt.Errorf("the key of the secrets has %d bytes, not %d", len(key), SecretsKeySize)
	}
	// a key to encrypt, another to check: the check gives nothing on the first
	sealKey, err := hkdf.Key(sha256.New, key, nil, "authway-server secrets: aes-256-gcm", 32)
	if err != nil {
		return nil, err
	}
	checkKey, err := hkdf.Key(sha256.New, key, nil, "authway-server secrets: check", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, checkKey)
	mac.Write([]byte("authway-server secrets"))
	return &secrets{aead: aead, check: "v1:" + hex.EncodeToString(mac.Sum(nil))}, nil
}

// seal encrypts a value of a column. Without a key, or empty, it stays as it is.
func (s *secrets) seal(value, column string) string {
	if s == nil || value == "" {
		return value
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("authway-server: crypto/rand failed: " + err.Error())
	}
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(s.aead.Seal(nonce, nonce, []byte(value), []byte(column)))
}

// open decrypts a value of a column. A value that isn't encrypted is given as it is.
func (s *secrets) open(value, column string) (string, error) {
	data, sealed := strings.CutPrefix(value, sealedPrefix)
	if !sealed {
		return value, nil
	}
	if s == nil {
		return "", ErrSecretsKeyMissing
	}
	raw, err := base64.RawStdEncoding.DecodeString(data)
	size := s.aead.NonceSize()
	if err != nil || len(raw) < size {
		return "", fmt.Errorf("a secret of %s is damaged", column)
	}
	plain, err := s.aead.Open(nil, raw[:size], raw[size:], []byte(column))
	if err != nil {
		return "", fmt.Errorf("a secret of %s can't be decrypted: damaged, or encrypted with another key", column)
	}
	return string(plain), nil
}

// UseSecretsKey gives the key of the secrets, right after Open: nil for none. With a key, a wrong one is refused, and
// the secrets not encrypted yet are encrypted now, in one transaction: it returns how many. The first time, it notes
// the copies of the database next to it, which keep the secrets unencrypted (PlainCopies). Without a key, a database
// whose secrets are encrypted is refused.
func (s *Store) UseSecretsKey(key []byte) (int, error) {
	var sec *secrets
	if key != nil {
		var err error
		if sec, err = newSecrets(key); err != nil {
			return 0, err
		}
	}
	check, err := s.Q().Meta(metaSecretsCheck)
	if err != nil {
		return 0, err
	}
	if sec == nil {
		if check != "" {
			return 0, ErrSecretsKeyMissing
		}
		return 0, nil
	}
	if check != "" && !hmac.Equal([]byte(check), []byte(sec.check)) {
		return 0, ErrSecretsKeyWrong
	}
	count := 0
	err = s.Tx(func(tx *Tx) error {
		for _, name := range secretColumns {
			sealed, err := tx.sealColumn(sec, name)
			if err != nil {
				return err
			}
			count += sealed
		}
		for key := range secretMeta {
			var value string
			err := tx.q.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&value)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if value != "" && !strings.HasPrefix(value, sealedPrefix) {
				if _, err := tx.q.Exec("UPDATE meta SET value = ? WHERE key = ?", sec.seal(value, "meta."+key), key); err != nil {
					return err
				}
				count++
			}
		}
		if check != "" {
			return nil
		}
		// the first encryption: the copies made before keep the secrets as they were
		copies, err := json.Marshal(s.copiesNotEncrypted())
		if err != nil {
			return err
		}
		if err := tx.SetMeta(metaPlainCopies, string(copies)); err != nil {
			return err
		}
		return tx.SetMeta(metaSecretsCheck, sec.check)
	})
	if err != nil {
		return 0, err
	}
	// rewritten once the secrets are encrypted, and again after any start that encrypted more: also when the start
	// that encrypted them stopped before the rewrite
	rewritten, err := s.Q().Meta(metaSecretsRewritten)
	if err != nil {
		return 0, err
	}
	if count > 0 || rewritten == "" {
		if err := s.rewrite(); err != nil {
			return 0, fmt.Errorf("the secrets are encrypted, but their values of before are still in the database file: %w", err)
		}
		if err := s.Q().SetMeta(metaSecretsRewritten, "1"); err != nil {
			return 0, err
		}
	}
	s.secrets = sec
	return count, nil
}

// rewrite makes the database file again from the values of now. The values of before stay in the file otherwise: in
// its pages until a checkpoint writes the new ones from the WAL, and in the free space of the pages after it. VACUUM
// rebuilds every page, and the checkpoint puts them in the database file and empties the WAL.
func (s *Store) rewrite() error {
	if _, err := s.db.Exec("VACUUM"); err != nil {
		return err
	}
	var busy, frames, written int
	if err := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &written); err != nil {
		return err
	}
	if busy != 0 {
		return errors.New("the checkpoint of the WAL couldn't finish")
	}
	return nil
}

// sealColumn encrypts the values of a column that aren't encrypted yet, as they are: no change of their row
func (t *Tx) sealColumn(sec *secrets, name string) (int, error) {
	table, column, _ := strings.Cut(name, ".")
	rows, err := t.q.Query(fmt.Sprintf("SELECT id, %s FROM %s WHERE %s != '' AND %s NOT LIKE '%s%%'", column, table, column,
		column, sealedPrefix))
	if err != nil {
		return 0, err
	}
	values := map[int64]string{}
	for rows.Next() {
		var id int64
		var value string
		if err := rows.Scan(&id, &value); err != nil {
			rows.Close()
			return 0, err
		}
		values[id] = value
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for id, value := range values {
		if _, err := t.q.Exec(fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ?", table, column), sec.seal(value, name), id); err != nil {
			return 0, err
		}
	}
	return len(values), nil
}

// SecretsEncrypted says whether the secrets of the database are encrypted.
func (s *Store) SecretsEncrypted() bool {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	return s.secrets != nil
}

// SealValue encrypts a configuration secret (such as ha-config.json's shared HA secret) using the active
// database secrets key, returning value unchanged if database encryption is not enabled.
func (s *Store) SealValue(value, purpose string) string {
	s.dbMu.RLock()
	sec := s.secrets
	s.dbMu.RUnlock()
	return sec.seal(value, purpose)
}

// OpenValue decrypts a value sealed by SealValue, returning plaintext values unchanged for compatibility.
func (s *Store) OpenValue(value, purpose string) (string, error) {
	s.dbMu.RLock()
	sec := s.secrets
	s.dbMu.RUnlock()
	return sec.open(value, purpose)
}

// PlainCopies is the copies of the database that keep its secrets unencrypted, still there: the names of their
// folders, next to the database. They're the ones found at the first encryption.
func (s *Store) PlainCopies() []string {
	s.dbMu.RLock()
	if s.db == nil {
		s.dbMu.RUnlock()
		return nil
	}
	tx := &Tx{q: s.db, secrets: s.secrets}
	text, err := tx.Meta(metaPlainCopies)
	s.dbMu.RUnlock()
	if err != nil || text == "" {
		return nil
	}
	var names []string
	if json.Unmarshal([]byte(text), &names) != nil {
		return nil
	}
	var left []string
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(filepath.Dir(s.path), name)); err == nil {
			left = append(left, name)
		}
	}
	return left
}

// copiesNotEncrypted lists the folders next to the database with a copy of it whose secrets aren't encrypted: the
// copies of install.sh before an upgrade or a rollback, and the ones before a change of the schema
func (s *Store) copiesNotEncrypted() []string {
	dir := filepath.Dir(s.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(dir, entry.Name(), filepath.Base(s.path))
		if _, err := os.Stat(path); err == nil && !encryptedCopy(path) {
			names = append(names, entry.Name())
		}
	}
	return names
}

// encryptedCopy says whether a copy of the database has its secrets encrypted: not when it can't be read
func encryptedCopy(path string) bool {
	db, err := sql.Open("sqlite", "file:"+uriPath(path)+"?mode=ro&immutable=1")
	if err != nil {
		return false
	}
	defer db.Close()
	var check string
	return db.QueryRow("SELECT value FROM meta WHERE key = ?", metaSecretsCheck).Scan(&check) == nil && check != ""
}
