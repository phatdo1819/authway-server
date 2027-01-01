// Package store keeps the configuration and the sessions in a SQLite database.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	// a name or a value that must be unique is taken
	ErrConflict = errors.New("conflict")
)

// the changes of the schema, in order: never edit one that is released, add a new one
var migrations = []string{
	`CREATE TABLE meta (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	CREATE TABLE admins (
		id INTEGER PRIMARY KEY,
		username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		password_hash TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE users (
		id INTEGER PRIMARY KEY,
		username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		full_name TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL DEFAULT '',
		totp_secret TEXT NOT NULL DEFAULT '',
		disabled INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE servers (
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE COLLATE NOCASE,
		interface TEXT NOT NULL UNIQUE,
		enabled INTEGER NOT NULL DEFAULT 1,
		listen_port INTEGER NOT NULL UNIQUE,
		public_host TEXT NOT NULL,
		public_port INTEGER NOT NULL DEFAULT 0,
		private_key TEXT NOT NULL,
		network TEXT NOT NULL,
		networks TEXT NOT NULL DEFAULT '[]',
		dns TEXT NOT NULL DEFAULT '[]',
		mtu INTEGER NOT NULL DEFAULT 0,
		keepalive INTEGER NOT NULL DEFAULT 25,
		auth_mode TEXT NOT NULL DEFAULT 'key',
		session_timeout INTEGER NOT NULL DEFAULT 28800,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE peers (
		id INTEGER PRIMARY KEY,
		server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		name TEXT NOT NULL COLLATE NOCASE,
		enabled INTEGER NOT NULL DEFAULT 1,
		user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
		address TEXT NOT NULL,
		private_key TEXT NOT NULL,
		public_key TEXT NOT NULL UNIQUE,
		preshared_key TEXT NOT NULL,
		route_all INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE (server_id, name),
		UNIQUE (server_id, address),
		UNIQUE (server_id, user_id)
	);
	CREATE TABLE sessions (
		id INTEGER PRIMARY KEY,
		server_id INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		user_id INTEGER NOT NULL,
		server_name TEXT NOT NULL,
		peer_name TEXT NOT NULL,
		username TEXT NOT NULL,
		address TEXT NOT NULL,
		endpoint TEXT NOT NULL DEFAULT '',
		started_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		ended_at INTEGER NOT NULL DEFAULT 0,
		end_reason TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX sessions_by_end ON sessions (ended_at, started_at);
	CREATE TABLE events (
		id INTEGER PRIMARY KEY,
		at INTEGER NOT NULL,
		kind TEXT NOT NULL,
		server_name TEXT NOT NULL DEFAULT '',
		peer_name TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX events_by_time ON events (at);`,
	`ALTER TABLE servers ADD COLUMN lock_endpoint TEXT NOT NULL DEFAULT 'strict';
	ALTER TABLE servers ADD COLUMN detect_copies INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE servers ADD COLUMN block_copies INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE servers ADD COLUMN redirect INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE servers ADD COLUMN fallback_endpoints TEXT NOT NULL DEFAULT '[]';
	ALTER TABLE peers ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE sessions ADD COLUMN paused_at INTEGER NOT NULL DEFAULT 0;
	CREATE TABLE alerts (
		id INTEGER PRIMARY KEY,
		peer_id INTEGER NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
		at INTEGER NOT NULL,
		kind TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT '',
		addresses TEXT NOT NULL DEFAULT '[]'
	);
	CREATE INDEX alerts_by_peer ON alerts (peer_id, at);`,
	`ALTER TABLE admins ADD COLUMN full_name TEXT NOT NULL DEFAULT '';
	ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';
	ALTER TABLE admins ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
	ALTER TABLE admins ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE admins ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE admins ADD COLUMN last_login_at INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE admins ADD COLUMN last_login_from TEXT NOT NULL DEFAULT '';
	ALTER TABLE admins ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;`,
	`ALTER TABLE servers ADD COLUMN device_binding INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE servers ADD COLUMN machine_id INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE servers ADD COLUMN client_to_client INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE servers ADD COLUMN reachable_servers TEXT NOT NULL DEFAULT '[]';
	CREATE TABLE devices (
		peer_id INTEGER PRIMARY KEY REFERENCES peers(id) ON DELETE CASCADE,
		window_until INTEGER NOT NULL DEFAULT 0,
		device_key TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		device_name TEXT NOT NULL DEFAULT '',
		machine_id TEXT NOT NULL DEFAULT '',
		enrolled_at INTEGER NOT NULL DEFAULT 0,
		last_used_at INTEGER NOT NULL DEFAULT 0,
		last_from TEXT NOT NULL DEFAULT '',
		wireguard_key TEXT NOT NULL DEFAULT '',
		wireguard_key_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE UNIQUE INDEX devices_by_wireguard_key ON devices (wireguard_key) WHERE wireguard_key != '';
	CREATE TABLE connections (
		id INTEGER PRIMARY KEY,
		server_id INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		server_name TEXT NOT NULL,
		peer_name TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT '',
		address TEXT NOT NULL,
		endpoint TEXT NOT NULL DEFAULT '',
		started_at INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		ended_at INTEGER NOT NULL DEFAULT 0,
		received INTEGER NOT NULL DEFAULT 0,
		sent INTEGER NOT NULL DEFAULT 0,
		rx_start INTEGER NOT NULL DEFAULT 0,
		tx_start INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX connections_by_end ON connections (ended_at, last_seen);`,
	// 5: the administrator who made a change in the web UI
	`ALTER TABLE events ADD COLUMN actor TEXT NOT NULL DEFAULT '';`,
	// 6: the IPv6 network of the tunnels
	`ALTER TABLE servers ADD COLUMN network6 TEXT NOT NULL DEFAULT '';`,
	// 7: the servers routed to their networks, without the address translation
	`ALTER TABLE servers ADD COLUMN routed INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE servers ADD COLUMN inbound INTEGER NOT NULL DEFAULT 0;`,
	// 8: the access rules of the peers: '' for all the networks of their server, else a JSON list of networks
	`ALTER TABLE peers ADD COLUMN access TEXT NOT NULL DEFAULT '';`,
	// 9: what the forms of the web UI edit counts its changes, and keeps who made the latest: a form saved over a
	// change made since it opened is refused instead of undoing it
	`ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE users ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE peers ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE peers ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE servers ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE servers ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE admins ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE admins ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';`,
	// 10: when a code of the authenticator of a user first worked: 0 while nobody has shown the key was scanned. A
	// key of before counts as used when its user had a session on a server that asks for a code since it was made
	// (the latest user_mfa_on event, when the history still has it)
	`ALTER TABLE users ADD COLUMN totp_confirmed_at INTEGER NOT NULL DEFAULT 0;
	UPDATE users SET totp_confirmed_at = COALESCE((
		SELECT MAX(sessions.started_at) FROM sessions JOIN servers ON servers.id = sessions.server_id
		WHERE sessions.user_id = users.id AND servers.auth_mode = 'password_otp'
		AND sessions.started_at >= COALESCE((
			SELECT MAX(events.at) FROM events
			WHERE events.kind = 'user_mfa_on' AND events.username = users.username COLLATE NOCASE), 0)
	), 0) WHERE totp_secret != '';`,
	// 11: the browsers where an administrator chose to be remembered: the password is enough there, without a code of
	// the authenticator, until expires_at. bound is a fingerprint of the password and the authenticator of when it was
	// remembered: a new one of either ends it.
	`CREATE TABLE admin_devices (
		id INTEGER PRIMARY KEY,
		admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		bound TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL DEFAULT 0,
		last_used_from TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX admin_devices_admin ON admin_devices(admin_id);`,
	// 12: the users synced from Active Directory: the objectGUID of their account, in hex. '' for a local user; a user
	// of the directory has no password of its own, the directory checks it
	`ALTER TABLE users ADD COLUMN directory_id TEXT NOT NULL DEFAULT '';
	CREATE UNIQUE INDEX users_by_directory_id ON users (directory_id) WHERE directory_id != '';`,
	// 13: the devices that wait for an administrator: the peers whose new device needs to be approved, the choice of
	// the new peers of each server, and the device that logged in and waits for it
	`ALTER TABLE servers ADD COLUMN device_approval INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE peers ADD COLUMN device_approval INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE devices ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;`,
	// 14: the flow logs: the connections of each peer to each destination and port, by hour, with their bytes
	`CREATE TABLE flows (
		id INTEGER PRIMARY KEY,
		hour INTEGER NOT NULL,
		server_id INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		server_name TEXT NOT NULL,
		peer_name TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT '',
		protocol INTEGER NOT NULL,
		address TEXT NOT NULL,
		port INTEGER NOT NULL DEFAULT 0,
		name TEXT NOT NULL DEFAULT '',
		connections INTEGER NOT NULL DEFAULT 0,
		sent INTEGER NOT NULL DEFAULT 0,
		received INTEGER NOT NULL DEFAULT 0,
		first_at INTEGER NOT NULL,
		last_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX flows_by_key ON flows (hour, peer_id, protocol, address, port);
	CREATE INDEX flows_by_time ON flows (last_at);`,
	// 15: the secrets can be encrypted (secrets.go). No new table or column, but a version of before would take the
	// encrypted values for keys and secrets: it refuses the database instead. The first start with a key encrypts them
	`DELETE FROM meta WHERE key IN ('secrets_key', 'secrets_plain_copies');`,
}

// Store is safe for concurrent use: database/sql serializes on its single connection.
type Store struct {
	dbMu sync.RWMutex
	db   *sql.DB
	path string
	// Migrated says what Open did to an existing database of an older version: its schema of before, and where it
	// copied it first. Zero when the schema didn't change.
	Migrated Migration
	// the key of the secrets, nil without one: set once by UseSecretsKey, before the store is used
	secrets *secrets
}

// Migration is a change of the schema of an existing database, copied first.
type Migration struct {
	From, To int
	Copy     string
}

// Schema is the version of the schema of this version of Authway Server.
func Schema() int {
	return len(migrations)
}

// uriPath is a path in the URI of a database, file:<path>?...: the characters the URI reads, % ? and #, escaped, so
// a data folder named "VPN #2" is the folder, not a cut path
func uriPath(path string) string {
	return strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(path)
}

func openDB(path string) (*sql.DB, error) {
	dsn := "file:" + uriPath(path) + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// one connection: SQLite writes one at a time anyway, and the pragmas hold for every query
	db.SetMaxOpenConns(1)
	return db, nil
}

// Open opens the database at path, creating it and updating its schema when needed. An existing database is copied
// first, so the version of before can start again with it: see Migrated.
func Open(path string) (*Store, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	store := &Store{db: db, path: path}
	if err := store.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

// SchemaOf returns the version of the schema of the database at path, without changing it: 0 when there is none. Only
// while no Authway Server uses it.
func SchemaOf(path string) (int, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	db, err := openDB(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var version int
	err = db.QueryRow("PRAGMA user_version").Scan(&version)
	return version, err
}

func (s *Store) Close() error {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("the database is from a newer version of Authway Server (schema %d, this version knows %d): "+
			"start that version again, or put back the copy of the database made before the upgrade", version, len(migrations))
	}
	// an existing database of an older version: a copy first, which the version of before still opens
	if version > 0 && version < len(migrations) {
		saved, err := s.copyBefore(len(migrations))
		if err != nil {
			return fmt.Errorf("can't copy the database before changing its schema: %w", err)
		}
		s.Migrated = Migration{From: version, To: len(migrations), Copy: saved}
	}
	for index := version; index < len(migrations); index++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[index]); err != nil {
			tx.Rollback()
			return fmt.Errorf("schema %d: %w", index+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", index+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	// the lock mode off of up to 0.2.0 is roaming now, in the database too: everything reads the same value, and the
	// next change of the server is audited from it. No change of the schema: the versions of before know roaming
	if _, err := s.db.Exec("UPDATE servers SET lock_endpoint = ? WHERE lock_endpoint = ?", LockRoaming, LockOff); err != nil {
		return fmt.Errorf("lock mode: %w", err)
	}
	// the latest connection of a peer, for LatestConnections. An index, not a change of the schema: the versions of
	// before still open the database, and their queries are the same with it
	if _, err := s.db.Exec("CREATE INDEX IF NOT EXISTS connections_by_peer ON connections (peer_id, last_seen, id)"); err != nil {
		return fmt.Errorf("index of the connections: %w", err)
	}
	// the open session of a peer, for OpenSessionsOf: each request of a peer to the login page, and each DNS query of a
	// peer with names, asks for it. Only the open sessions are in it, so it stays small. An index too, as above
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS sessions_open_by_peer ON sessions (peer_id, started_at)
		WHERE ended_at = 0`); err != nil {
		return fmt.Errorf("index of the sessions: %w", err)
	}
	return nil
}

// copyBefore copies the database, whole and consistent, to before-schema<to>-<UTC date>/authway.db next to it. The
// copies stay: a schema changes seldom, and a copy is small.
func (s *Store) copyBefore(to int) (string, error) {
	folder := filepath.Join(filepath.Dir(s.path), fmt.Sprintf("before-schema%d-%s", to, time.Now().UTC().Format("20060102-150405")))
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	target := filepath.Join(folder, filepath.Base(s.path))
	if _, err := s.db.Exec("VACUUM INTO ?", target); err != nil {
		os.RemoveAll(folder)
		return "", err
	}
	return target, nil
}

// Tx runs fn in a transaction: all its changes are saved, or none.
func (s *Store) Tx(fn func(tx *Tx) error) error {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	if s.db == nil {
		return errors.New("database is closed")
	}
	sqlTx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(&Tx{q: sqlTx, secrets: s.secrets}); err != nil {
		sqlTx.Rollback()
		return err
	}
	return sqlTx.Commit()
}

// Tx has the same methods as Store, inside a transaction.
type Tx struct {
	q       querier
	secrets *secrets
}

type querier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

type lockedQuerier struct {
	s *Store
}

func (l lockedQuerier) Exec(query string, args ...any) (sql.Result, error) {
	l.s.dbMu.RLock()
	defer l.s.dbMu.RUnlock()
	if l.s.db == nil {
		return nil, errors.New("database is closed")
	}
	return l.s.db.Exec(query, args...)
}

func (l lockedQuerier) Query(query string, args ...any) (*sql.Rows, error) {
	l.s.dbMu.RLock()
	defer l.s.dbMu.RUnlock()
	if l.s.db == nil {
		return nil, errors.New("database is closed")
	}
	return l.s.db.Query(query, args...)
}

func (l lockedQuerier) QueryRow(query string, args ...any) *sql.Row {
	l.s.dbMu.RLock()
	defer l.s.dbMu.RUnlock()
	return l.s.db.QueryRow(query, args...)
}

// Q gives the methods of the store outside a transaction, synchronized against ReplaceFrom swaps.
func (s *Store) Q() *Tx {
	s.dbMu.RLock()
	sec := s.secrets
	s.dbMu.RUnlock()
	return &Tx{q: lockedQuerier{s: s}, secrets: sec}
}

func conflict(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func toJSON(values []string) string {
	if values == nil {
		values = []string{}
	}
	data, _ := json.Marshal(values)
	return string(data)
}

func fromJSON(text string) []string {
	var values []string
	if json.Unmarshal([]byte(text), &values) != nil || values == nil {
		return []string{}
	}
	return values
}

// accessToText keeps the access rules of a peer: "" for all the networks of its server (nil), else a JSON list
func accessToText(values []string) string {
	if values == nil {
		return ""
	}
	return toJSON(values)
}

func accessFromText(text string) []string {
	if text == "" {
		return nil
	}
	return fromJSON(text)
}

func idsToJSON(values []int64) string {
	if values == nil {
		values = []int64{}
	}
	data, _ := json.Marshal(values)
	return string(data)
}

func idsFromJSON(text string) []int64 {
	var values []int64
	if json.Unmarshal([]byte(text), &values) != nil || values == nil {
		return []int64{}
	}
	return values
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// Meta returns a value of the meta table, "" when missing. The secret ones are decrypted.
func (t *Tx) Meta(key string) (string, error) {
	var value string
	err := t.q.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err == nil && secretMeta[key] {
		value, err = t.secrets.open(value, "meta."+key)
	}
	return value, err
}

// SetMeta sets a value of the meta table. The secret ones are encrypted, with a key.
func (t *Tx) SetMeta(key, value string) error {
	if secretMeta[key] {
		value = t.secrets.seal(value, "meta."+key)
	}
	_, err := t.q.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}
