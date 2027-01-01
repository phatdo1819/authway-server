package core

import (
	"encoding/json"

	"github.com/phatdo1819/authway-server/internal/store"
)

const metaAdminSessions = "admin_sessions"

// AdminSessionRecord stores non-secret metadata (cookie SHA-256 fingerprint, never raw token) so
// administrator Web UI logins survive container upgrades and HA VIP failovers.
type AdminSessionRecord struct {
	Key     string `json:"key"`
	AdminID int64  `json:"admin_id"`
	Created int64  `json:"created"`
	Seen    int64  `json:"seen"`
}

// SaveAdminSessions persists active hashed Web UI session records into SQLite meta and schedules HA sync.
func (s *Service) SaveAdminSessions(records []AdminSessionRecord) {
	if len(records) > 100 {
		records = records[len(records)-100:]
	}
	raw, err := json.Marshal(records)
	if err != nil {
		s.log.Warn("can't encode admin sessions", "error", err)
		return
	}
	if err := s.db.Tx(func(tx *store.Tx) error {
		return tx.SetMeta(metaAdminSessions, string(raw))
	}); err != nil {
		s.log.Warn("can't save admin sessions", "error", err)
		return
	}
	if s.currentHA() != nil && s.haActive() {
		s.haWakeLocked()
	}
}

// LoadAdminSessions reads persisted hashed Web UI session records from SQLite meta.
func (s *Service) LoadAdminSessions() ([]AdminSessionRecord, error) {
	raw, err := s.db.Q().Meta(metaAdminSessions)
	if err != nil || raw == "" {
		return nil, err
	}
	var records []AdminSessionRecord
	if err := json.Unmarshal([]byte(raw), &records); err != nil {
		return nil, err
	}
	return records, nil
}
