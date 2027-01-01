package core

import (
	"time"

	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/system"
)

// System is the System page now: the resources of the host, the interfaces, and the checks, with what Authway
// Server knows of itself.
func (s *Service) System() (system.Snapshot, error) {
	if s.opts.System == nil {
		return system.Snapshot{}, ErrNotFound
	}
	s.mu.Lock()
	state := system.State{ApplyError: s.applyError, ApplyWarning: s.applyWarning, StatsError: s.statsError, StatsAt: s.statsAt}
	if s.opts.Directory != nil && s.directorySettingsLocked().Enabled {
		status := s.directoryStatus
		state.Directory = &system.DirectoryState{Error: status.Error, Members: status.Members, Held: len(status.Held),
			Unanswered: status.Unanswered}
		if status.At != 0 {
			state.Directory.At = time.Unix(status.At, 0)
		}
		if status.PasswordExpires != 0 {
			state.Directory.PasswordExpires = time.Unix(status.PasswordExpires, 0)
		}
	}
	servers, err := s.db.Q().Servers()
	if err == nil {
		state.Names = s.namesStateLocked(servers)
	}
	s.mu.Unlock()
	if err != nil {
		return system.Snapshot{}, err
	}
	state.Secrets = &system.SecretsState{Encrypted: s.db.SecretsEncrypted(), PlainCopies: s.db.PlainCopies()}
	if st := s.HAStatus(); st.Enabled {
		hs := &system.HAState{
			Mode: st.Mode, Role: st.Role, PeerURL: st.PeerURL,
			InSync: st.InSync, LastSyncError: st.LastSyncError, ApplyError: st.ApplyError, SplitBrain: st.SplitBrain,
			Servers: st.LocalCounts.Servers, Users: st.LocalCounts.Users, Peers: st.LocalCounts.Peers,
			Sessions: st.LocalCounts.Sessions, Admins: st.LocalCounts.Admins,
		}
		if st.LastSyncAt != 0 {
			hs.LastSyncAt = time.Unix(st.LastSyncAt, 0)
		}
		state.HA = hs
	}
	if status, err := s.FlowStatus(); err == nil && status.Mode != FlowsOff {
		state.Flows = &system.FlowsState{Mode: status.Mode, Days: status.Days, Recording: status.Recording, Error: status.Error,
			Bytes: status.Bytes, Lost: status.Lost, Dropped: status.Dropped, Rows: status.Rows, MaxRows: status.MaxRows}
	}
	for _, server := range servers {
		if server.Enabled {
			state.Servers = append(state.Servers, system.ServerInterface{Name: server.Name, Interface: server.Interface})
			if server.Network6 != "" {
				state.IPv6Servers = append(state.IPv6Servers, server.Name)
			}
			if server.Routed {
				state.Routed = append(state.Routed, system.RoutedServer{Name: server.Name, Routes: s.routesOf(&server)})
			}
		}
	}
	// it reads files and the disks: outside the lock
	return s.opts.System.Snapshot(state), nil
}

// namesStateLocked is what the names in the access rules may open: nil when no enabled peer of an enabled server with
// networks has names
func (s *Service) namesStateLocked(servers []store.Server) *system.NamesState {
	count := 0
	for _, server := range servers {
		if !server.Enabled || len(server.Networks) == 0 {
			continue
		}
		peers, err := s.db.Q().Peers(server.ID)
		if err != nil {
			continue
		}
		for _, peer := range peers {
			if peer.Enabled && hasNames(peer.Access) {
				count++
			}
		}
	}
	if count == 0 {
		return nil
	}
	return &system.NamesState{Peers: count, InternalDomains: s.internalDomainsLocked()}
}

// SystemHistory is the history of the latest seconds, the points after since only.
func (s *Service) SystemHistory(seconds int, since int64) (system.History, error) {
	if s.opts.System == nil {
		return system.History{}, ErrNotFound
	}
	return s.opts.System.History(seconds, since), nil
}

// SystemLog is the latest lines of the log, the newest first: the warnings and the errors, or all.
func (s *Service) SystemLog(all bool) ([]system.LogEntry, error) {
	if s.opts.System == nil {
		return nil, ErrNotFound
	}
	return s.opts.System.Log().Entries(all), nil
}
