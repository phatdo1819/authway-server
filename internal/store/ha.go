package store

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/phatdo1819/authway-server/internal/ha"
)

// Snapshot creates a consistent, self-contained SQLite copy of the live database (WAL included) using VACUUM INTO.
func (s *Store) Snapshot() ([]byte, error) {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	if s.db == nil {
		return nil, errors.New("database is closed")
	}
	tmpDir, err := os.MkdirTemp(filepath.Dir(s.path), ".ha-snap-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	// VACUUM INTO requires the destination file not to exist yet.
	snapPath := filepath.Join(tmpDir, "snapshot.db")

	if _, err := s.db.Exec("VACUUM INTO ?", snapPath); err != nil {
		return nil, err
	}
	return os.ReadFile(snapPath)
}

// ReplaceFrom atomically validates and replaces the database file from a Snapshot produced by another node,
// keeping the current database intact if validation fails.
func (s *Store) ReplaceFrom(data []byte) error {
	if len(data) < 100 || string(data[:16]) != "SQLite format 3\x00" {
		return errors.New("invalid SQLite snapshot")
	}
	dir := filepath.Dir(s.path)
	incoming := filepath.Join(dir, filepath.Base(s.path)+".ha-incoming")
	if err := os.WriteFile(incoming, data, 0o600); err != nil {
		return err
	}
	removeIncoming := true
	defer func() {
		if removeIncoming {
			os.Remove(incoming)
		}
		os.Remove(incoming + "-wal")
		os.Remove(incoming + "-shm")
	}()

	checkDB, err := openDB(incoming)
	if err != nil {
		return fmt.Errorf("open HA snapshot: %w", err)
	}
	var version int
	if err := checkDB.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		checkDB.Close()
		return fmt.Errorf("read HA snapshot schema: %w", err)
	}
	if version <= 0 || version > len(migrations) {
		checkDB.Close()
		return fmt.Errorf("unsupported HA snapshot schema %d (supported 1..%d)", version, len(migrations))
	}
	var quickCheck string
	if err := checkDB.QueryRow("PRAGMA quick_check(1)").Scan(&quickCheck); err != nil || quickCheck != "ok" {
		checkDB.Close()
		return fmt.Errorf("corrupt HA snapshot: %s %v", quickCheck, err)
	}
	var checkMeta string
	err = checkDB.QueryRow("SELECT value FROM meta WHERE key = ?", metaSecretsCheck).Scan(&checkMeta)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		checkDB.Close()
		return fmt.Errorf("read HA snapshot secrets metadata: %w", err)
	}
	checkDB.Close()

	// Ensure encryption key compatibility with this node's AUTHWAY_SECRETS_KEY*.
	switch {
	case checkMeta != "" && s.secrets == nil:
		return ErrSecretsKeyMissing
	case checkMeta != "" && subtle.ConstantTimeCompare([]byte(checkMeta), []byte(s.secrets.check)) != 1:
		return ErrSecretsKeyWrong
	case checkMeta == "" && s.secrets != nil:
		return errors.New("HA snapshot is unencrypted while this node requires database secrets encryption")
	}

	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
	os.Remove(s.path + "-wal")
	os.Remove(s.path + "-shm")
	backup := s.path + ".ha-prev"
	os.Remove(backup)
	hadBackup := false
	if err := os.Rename(s.path, backup); err == nil {
		hadBackup = true
	} else if !errors.Is(err, os.ErrNotExist) {
		if prev, reopenErr := openDB(s.path); reopenErr == nil {
			s.db = prev
		}
		return err
	}
	restoreBackup := func() {
		if hadBackup {
			os.Remove(s.path + "-wal")
			os.Remove(s.path + "-shm")
			_ = os.Rename(backup, s.path)
		}
		if prev, reopenErr := openDB(s.path); reopenErr == nil {
			s.db = prev
		}
	}
	if err := os.Rename(incoming, s.path); err != nil {
		restoreBackup()
		return err
	}
	removeIncoming = false
	reopened, err := openDB(s.path)
	if err != nil {
		restoreBackup()
		return err
	}
	store := &Store{db: reopened, path: s.path, secrets: s.secrets}
	if err := store.migrate(); err != nil {
		reopened.Close()
		restoreBackup()
		return err
	}
	s.db = reopened
	if hadBackup {
		os.Remove(backup)
	}
	return nil
}

// HACounts returns a consistent count of core replicated resources in a single query.
func (t *Tx) HACounts() (ha.ResourceCounts, error) {
	var counts ha.ResourceCounts
	err := t.q.QueryRow(`
		SELECT
			(SELECT COUNT(*) FROM servers),
			(SELECT COUNT(*) FROM users),
			(SELECT COUNT(*) FROM peers),
			(SELECT COUNT(*) FROM sessions WHERE ended_at = 0),
			(SELECT COUNT(*) FROM admins WHERE disabled = 0)`).
		Scan(&counts.Servers, &counts.Users, &counts.Peers, &counts.Sessions, &counts.Admins)
	return counts, err
}
