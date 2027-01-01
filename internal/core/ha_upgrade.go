package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/store"
)

const (
	haUpgradeAgentFile   = "upgrade-agent.json"
	haUpgradeRequestFile = "upgrade-request.json"
	haUpgradeStatusFile  = "upgrade-status.json"
	haUpgradeWaitTimeout = 3 * time.Minute
	defaultGitHubRepo    = "phatdo1819/authway-server"
	releaseCheckTTL      = 6 * time.Hour
	releaseCheckErrTTL   = 5 * time.Minute
	maxReleaseNotesRunes = 400
)

type hostUpgradeAgentInfo struct {
	Installed bool   `json:"installed"`
	Repo      string `json:"repo"`
	UpdatedAt int64  `json:"updated_at"`
}

type hostUpgradeRequest struct {
	ID            string `json:"id"`
	Tag           string `json:"tag"`
	FailoverFirst bool   `json:"failover_first"`
	RequestedAt   int64  `json:"requested_at"`
	RequestedBy   string `json:"requested_by,omitempty"`
}

func (s *Service) upgradeDataDir() string {
	if s.haOpts != nil {
		if s.haOpts.RoleFile != "" {
			return filepath.Dir(s.haOpts.RoleFile)
		}
		if s.haOpts.ConfigFile != "" {
			return filepath.Dir(s.haOpts.ConfigFile)
		}
	}
	if m := s.currentHA(); m != nil {
		if m.cfg.RoleFile != "" {
			return filepath.Dir(m.cfg.RoleFile)
		}
		if m.cfg.ConfigFile != "" {
			return filepath.Dir(m.cfg.ConfigFile)
		}
	}
	return ""
}

// LocalUpgradeStatus inspects host updater readiness and the latest host-side upgrade progress on this node.
func (s *Service) LocalUpgradeStatus() ha.NodeUpgradeStatus {
	dir := s.upgradeDataDir()
	out := ha.NodeUpgradeStatus{Phase: "idle"}
	if dir == "" {
		return out
	}
	if raw, err := os.ReadFile(filepath.Join(dir, haUpgradeAgentFile)); err == nil {
		var info hostUpgradeAgentInfo
		if json.Unmarshal(raw, &info) == nil && info.Installed {
			out.Ready = true
			out.Repo = strings.TrimSpace(info.Repo)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, haUpgradeStatusFile)); err == nil {
		var st ha.NodeUpgradeStatus
		if json.Unmarshal(raw, &st) == nil {
			st.Ready = out.Ready
			if st.Repo == "" {
				st.Repo = out.Repo
			}
			if st.Phase == "" {
				st.Phase = "idle"
			}
			return st
		}
	}
	return out
}

func (s *Service) writeLocalUpgradeRequest(req hostUpgradeRequest) error {
	dir := s.upgradeDataDir()
	if dir == "" {
		return errors.New("upgrade data directory is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(dir, haUpgradeRequestFile)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// HAUpgradeStatus returns the combined cluster rolling-upgrade status across this node and its HA peer.
func (s *Service) HAUpgradeStatus() ha.ClusterUpgradeStatus {
	local := s.LocalUpgradeStatus()
	s.haUpgradeMu.Lock()
	cur := s.haUpgrade
	s.haUpgradeMu.Unlock()

	cur.Local = local
	if m := s.currentHA(); m != nil {
		m.mu.Lock()
		if m.lastPeer != nil && m.lastPeer.Upgrade != nil {
			cp := *m.lastPeer.Upgrade
			cur.Peer = &cp
		}
		m.mu.Unlock()
	}
	if cur.Phase == "" {
		cur.Phase = "idle"
		// If this node recently completed or failed a host upgrade (e.g. after container restart or VIP failover), reflect it.
		if local.Phase != "" && local.Phase != "idle" && local.UpdatedAt > 0 {
			cur.ID = local.ID
			cur.Tag = local.Tag
			cur.StartedAt = local.StartedAt
			cur.UpdatedAt = local.UpdatedAt
			cur.Message = local.Message
			cur.Error = local.Error
			switch local.Phase {
			case "completed":
				cur.Phase = "completed"
				if m := s.currentHA(); m != nil && local.ID != "" {
					if cur.Peer != nil && cur.Peer.ID == local.ID {
						if cur.Peer.UpdatedAt > cur.UpdatedAt {
							cur.UpdatedAt = cur.Peer.UpdatedAt
						}
						switch cur.Peer.Phase {
						case "pulling", "failing_over", "restarting", "verifying":
							cur.Phase = "upgrading_active"
							if cur.Peer.Message != "" {
								cur.Message = cur.Peer.Message
							} else {
								cur.Message = "VIP moved to upgraded Standby; waiting for former Primary node to finish upgrading..."
							}
						case "failed", "rolled_back":
							cur.Phase = "failed"
							cur.Message = "Upgraded Standby holds VIP, but former Primary upgrade failed/rolled back."
							cur.Error = cur.Peer.Error
						case "completed":
							cur.Phase = "completed"
							cur.Message = fmt.Sprintf("Both nodes upgraded to %s and verified healthy.", cur.Tag)
						}
					} else if cur.Peer == nil && s.now().Unix()-local.UpdatedAt < int64(haUpgradeWaitTimeout/time.Second) {
						cur.Phase = "upgrading_active"
						cur.Message = "VIP moved to upgraded Standby; waiting for former Primary node to finish restarting..."
					}
				}
			case "failed", "rolled_back":
				cur.Phase = "failed"
			default:
				cur.Phase = "upgrading_local"
			}
		}
	}
	cur.Release = s.LatestReleaseCached()
	return cur
}

func (s *Service) githubRepoSlug(localRepo string) string {
	if env := strings.TrimSpace(os.Getenv("AUTHWAY_GITHUB_REPO")); env != "" {
		low := strings.ToLower(env)
		if low == "off" || low == "disabled" || low == "none" {
			return ""
		}
		return strings.Trim(env, "/")
	}
	if strings.HasPrefix(localRepo, "ghcr.io/") {
		slug := strings.Trim(strings.TrimPrefix(localRepo, "ghcr.io/"), "/")
		if strings.Count(slug, "/") == 1 {
			return slug
		}
	}
	return defaultGitHubRepo
}

// LatestReleaseCached returns the cached GitHub Release check without blocking.
// If the cache is empty or expired, it starts a single background refresh.
func (s *Service) LatestReleaseCached() *ha.ReleaseInfo {
	now := s.now()
	s.releaseMu.Lock()
	var cached *ha.ReleaseInfo
	if s.releaseCache != nil {
		cp := *s.releaseCache
		cached = &cp
	}
	ttl := releaseCheckTTL
	if cached != nil && cached.Error != "" {
		ttl = releaseCheckErrTTL
	}
	needFetch := !s.releaseFetching && (cached == nil || now.Sub(s.releaseAt) >= ttl)
	if needFetch {
		s.releaseFetching = true
	}
	s.releaseMu.Unlock()

	if needFetch {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.CheckLatestRelease(ctx, true)
		}()
	}
	return cached
}

// CheckLatestRelease queries GitHub Releases for the latest public version and compares it against s.opts.Version.
func (s *Service) CheckLatestRelease(ctx context.Context, force bool) *ha.ReleaseInfo {
	now := s.now()
	if !force {
		s.releaseMu.Lock()
		if s.releaseCache != nil {
			ttl := releaseCheckTTL
			if s.releaseCache.Error != "" {
				ttl = releaseCheckErrTTL
			}
			if now.Sub(s.releaseAt) < ttl {
				cp := *s.releaseCache
				s.releaseMu.Unlock()
				return &cp
			}
		}
		s.releaseMu.Unlock()
	}

	defer func() {
		s.releaseMu.Lock()
		s.releaseFetching = false
		s.releaseMu.Unlock()
	}()

	local := s.LocalUpgradeStatus()
	repo := s.githubRepoSlug(local.Repo)
	curVer := strings.TrimSpace(s.opts.Version)
	info := &ha.ReleaseInfo{
		CurrentVersion: curVer,
		CheckedAt:      now.Unix(),
	}
	if repo == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		info.Error = err.Error()
		return s.storeReleaseCache(info, now)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "authway-server/"+curVer)
	if tok := strings.TrimSpace(os.Getenv("AUTHWAY_GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		info.Error = "Could not reach GitHub Releases"
		return s.storeReleaseCache(info, now)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		s.fetchLatestGitHubTag(ctx, client, repo, curVer, info)
		return s.storeReleaseCache(info, now)
	}
	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub API returned HTTP %d", resp.StatusCode)
		return s.storeReleaseCache(info, now)
	}

	var payload struct {
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		HTMLURL     string `json:"html_url"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
		Draft       bool   `json:"draft"`
		Prerelease  bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		info.Error = "Invalid response from GitHub Releases API"
		return s.storeReleaseCache(info, now)
	}

	tag, err := ha.NormalizeUpgradeTag(payload.TagName)
	if err != nil {
		info.Error = "Latest GitHub Release tag is not a valid semver tag"
		return s.storeReleaseCache(info, now)
	}

	info.LatestTag = tag
	info.LatestVersion = tag
	info.ReleaseName = strings.TrimSpace(payload.Name)
	if strings.HasPrefix(payload.HTMLURL, "https://github.com/") {
		info.ReleaseURL = payload.HTMLURL
	}
	info.PublishedAt = strings.TrimSpace(payload.PublishedAt)
	if notes := strings.TrimSpace(payload.Body); notes != "" {
		runes := []rune(notes)
		if len(runes) > maxReleaseNotesRunes {
			info.ReleaseNotes = strings.TrimSpace(string(runes[:maxReleaseNotesRunes])) + "…"
		} else {
			info.ReleaseNotes = notes
		}
	}
	if cmp, ok := ha.CompareSemver(curVer, tag); ok && cmp < 0 {
		info.UpdateAvailable = true
	}
	return s.storeReleaseCache(info, now)
}

// fetchLatestGitHubTag falls back to GitHub Git tags when the repository does not publish GitHub Releases.
func (s *Service) fetchLatestGitHubTag(ctx context.Context, client *http.Client, repo, curVer string, info *ha.ReleaseInfo) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/tags?per_page=100", repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		info.Error = err.Error()
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "authway-server/"+curVer)
	if tok := strings.TrimSpace(os.Getenv("AUTHWAY_GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		info.Error = "Could not reach GitHub tags API"
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub tags API returned HTTP %d", resp.StatusCode)
		return
	}

	var tags []struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&tags); err != nil {
		info.Error = "Invalid response from GitHub tags API"
		return
	}

	var bestStable, bestStableRaw string
	var bestAny, bestAnyRaw string
	for _, t := range tags {
		raw := strings.TrimSpace(t.Name)
		norm, err := ha.NormalizeUpgradeTag(raw)
		if err != nil || norm == "latest" {
			continue
		}
		if bestAny == "" {
			bestAny, bestAnyRaw = norm, raw
		} else if cmp, ok := ha.CompareSemver(bestAny, norm); ok && cmp < 0 {
			bestAny, bestAnyRaw = norm, raw
		}
		if !strings.Contains(norm, "-") {
			if bestStable == "" {
				bestStable, bestStableRaw = norm, raw
			} else if cmp, ok := ha.CompareSemver(bestStable, norm); ok && cmp < 0 {
				bestStable, bestStableRaw = norm, raw
			}
		}
	}

	chosen, chosenRaw := bestStable, bestStableRaw
	if chosen == "" {
		chosen, chosenRaw = bestAny, bestAnyRaw
	}
	if chosen == "" {
		info.Error = "No published GitHub Releases or semver tags found yet"
		return
	}

	info.LatestTag = chosen
	info.LatestVersion = chosen
	info.ReleaseName = chosenRaw
	info.ReleaseURL = fmt.Sprintf("https://github.com/%s/releases/tag/%s", repo, chosenRaw)
	if cmp, ok := ha.CompareSemver(curVer, chosen); ok && cmp < 0 {
		info.UpdateAvailable = true
	}
}

func (s *Service) storeReleaseCache(info *ha.ReleaseInfo, at time.Time) *ha.ReleaseInfo {
	s.releaseMu.Lock()
	cp := *info
	s.releaseCache = &cp
	s.releaseAt = at
	s.releaseMu.Unlock()
	out := *info
	return &out
}

func newUpgradeID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("upg-%d", time.Now().UnixNano())
	}
	return "upg-" + hex.EncodeToString(b[:])
}

func isUpgradeActivePhase(phase string) bool {
	switch phase {
	case "upgrading_passive", "syncing", "failing_over", "upgrading_active", "upgrading_local":
		return true
	}
	return false
}

// StartHAUpgrade initiates a 1-click zero-downtime rolling upgrade from the Web UI.
// In HA mode, it upgrades Passive first via POST /api/ha/upgrade, verifies health, syncs state,
// and then upgrades Active with controlled VIP failover.
func (s *Service) StartHAUpgrade(ctx context.Context, by Actor, input ha.UpgradeInput) (ha.ClusterUpgradeStatus, error) {
	tag, err := ha.NormalizeUpgradeTag(input.Tag)
	if err != nil {
		return ha.ClusterUpgradeStatus{}, haFieldErr("tag", "invalid", err.Error())
	}
	local := s.LocalUpgradeStatus()
	if !local.Ready {
		return ha.ClusterUpgradeStatus{}, haFieldErr("tag", "invalid", "Host updater is not installed on this node. Run sudo /opt/authway-server/deploy/ha/install-ha.sh first.")
	}

	m := s.currentHA()
	if m != nil && !s.haActive() {
		return ha.ClusterUpgradeStatus{}, ErrHAConflict
	}

	now := s.now().Unix()
	id := newUpgradeID()

	s.haUpgradeMu.Lock()
	if isUpgradeActivePhase(s.haUpgrade.Phase) {
		s.haUpgradeMu.Unlock()
		return ha.ClusterUpgradeStatus{}, haFieldErr("tag", "invalid", "A cluster rolling upgrade is already in progress.")
	}
	s.haUpgradeMu.Unlock()

	// Standalone mode (HA disabled): upgrade this node directly via host updater.
	if m == nil {
		if err := s.writeLocalUpgradeRequest(hostUpgradeRequest{
			ID:            id,
			Tag:           tag,
			FailoverFirst: false,
			RequestedAt:   now,
			RequestedBy:   by.Username,
		}); err != nil {
			return ha.ClusterUpgradeStatus{}, err
		}
		s.haUpgradeMu.Lock()
		s.haUpgrade = ha.ClusterUpgradeStatus{
			ID:        id,
			Phase:     "upgrading_local",
			Tag:       tag,
			StartedAt: now,
			UpdatedAt: now,
			Message:   fmt.Sprintf("Queued host upgrade to %s on this node.", tag),
		}
		s.haUpgradeMu.Unlock()
		s.mu.Lock()
		s.changeLocked(by, store.Event{Kind: "ha_changed", Detail: fmt.Sprintf("started upgrade to %s", tag)})
		s.mu.Unlock()
		return s.HAUpgradeStatus(), nil
	}

	// HA mode: verify peer is healthy and not in split-brain before starting.
	m.mu.Lock()
	splitBrain := m.splitBrain
	peer := m.lastPeer
	m.mu.Unlock()
	if splitBrain {
		return ha.ClusterUpgradeStatus{}, ErrHAConflict
	}
	if peer != nil && peer.Upgrade != nil && !peer.Upgrade.Ready {
		return ha.ClusterUpgradeStatus{}, haFieldErr("tag", "invalid", "Host updater is not installed on the Standby peer node. Run install-ha.sh on both nodes first.")
	}

	if err := s.sendHAUpgrade(ctx, m, ha.UpgradePeerRequest{
		SentAt: now,
		ID:     id,
		Tag:    tag,
	}); err != nil {
		return ha.ClusterUpgradeStatus{}, haFieldErr("tag", "unreachable", "Could not trigger upgrade on Standby peer: "+err.Error())
	}

	s.haUpgradeMu.Lock()
	s.haUpgrade = ha.ClusterUpgradeStatus{
		ID:        id,
		Phase:     "upgrading_passive",
		Tag:       tag,
		StartedAt: now,
		UpdatedAt: now,
		Message:   fmt.Sprintf("Upgrading Standby node to %s first (Active traffic unaffected)...", tag),
	}
	s.haUpgradeMu.Unlock()

	m.mu.Lock()
	m.recordEvent(now, "config", fmt.Sprintf("Started rolling cluster upgrade to %s (Standby first)", tag))
	m.mu.Unlock()

	s.mu.Lock()
	s.changeLocked(by, store.Event{Kind: "ha_changed", Detail: fmt.Sprintf("started HA rolling upgrade to %s", tag)})
	s.mu.Unlock()

	go s.monitorClusterUpgrade(m, id, tag, by.Username)
	return s.HAUpgradeStatus(), nil
}

func (s *Service) sendHAUpgrade(ctx context.Context, m *haManager, req ha.UpgradePeerRequest) error {
	sealed, err := m.keys.Seal(&req)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, status, err := s.doHARequest(reqCtx, m, http.MethodPost, "/api/ha/upgrade", sealed)
	if err != nil {
		return err
	}
	if status == http.StatusConflict {
		return ErrHAConflict
	}
	if status != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg == "" {
			return fmt.Errorf("peer upgrade HTTP %d", status)
		}
		return fmt.Errorf("peer upgrade HTTP %d: %s", status, msg)
	}
	return nil
}

func (s *Service) monitorClusterUpgrade(m *haManager, id, tag, actorName string) {
	deadline := time.Now().Add(haUpgradeWaitTimeout)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	failUpgrade := func(msg, errText string) {
		now := s.now().Unix()
		s.haUpgradeMu.Lock()
		if s.haUpgrade.ID == id {
			s.haUpgrade.Phase = "failed"
			s.haUpgrade.UpdatedAt = now
			s.haUpgrade.Message = msg
			s.haUpgrade.Error = errText
		}
		s.haUpgradeMu.Unlock()
		m.mu.Lock()
		m.recordEvent(now, "error", fmt.Sprintf("Rolling upgrade to %s aborted: %s", tag, errText))
		m.mu.Unlock()
	}

	for {
		if time.Now().After(deadline) {
			failUpgrade("Timed out waiting for Standby node upgrade; Active node was left untouched.", "standby upgrade timeout")
			return
		}
		if s.currentHA() != m || !s.haActive() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		resp, status, err := s.sendHACheck(ctx, m, "")
		cancel()
		if err == nil && status == http.StatusOK && resp.Upgrade != nil {
			m.mu.Lock()
			if m.lastPeer == nil {
				m.lastPeer = peerSummaryFromCheck(resp)
			} else {
				cp := *resp.Upgrade
				m.lastPeer.Upgrade = &cp
			}
			m.mu.Unlock()

			if resp.Upgrade.ID == id {
				switch resp.Upgrade.Phase {
				case "failed", "rolled_back":
					failUpgrade("Standby node upgrade failed and rolled back; Active node was left untouched.", resp.Upgrade.Error)
					return
				case "completed":
					if resp.Healthy {
						now := s.now().Unix()
						s.haUpgradeMu.Lock()
						s.haUpgrade.Phase = "syncing"
						s.haUpgrade.UpdatedAt = now
						s.haUpgrade.Message = "Standby upgraded and healthy. Syncing latest state before VIP failover..."
						s.haUpgradeMu.Unlock()

						syncCtx, syncCancel := context.WithTimeout(context.Background(), 20*time.Second)
						_ = s.syncHAOnce(syncCtx)
						syncCancel()

						now = s.now().Unix()
						s.haUpgradeMu.Lock()
						s.haUpgrade.Phase = "failing_over"
						s.haUpgrade.UpdatedAt = now
						s.haUpgrade.Message = fmt.Sprintf("Migrating VIP to upgraded Standby and upgrading this node to %s...", tag)
						s.haUpgradeMu.Unlock()

						if err := s.writeLocalUpgradeRequest(hostUpgradeRequest{
							ID:            id,
							Tag:           tag,
							FailoverFirst: true,
							RequestedAt:   now,
							RequestedBy:   actorName,
						}); err != nil {
							failUpgrade("Standby upgraded, but failed to queue Active node upgrade.", err.Error())
							return
						}
						m.mu.Lock()
						m.recordEvent(now, "config", fmt.Sprintf("Standby upgraded to %s; triggering VIP failover and Active upgrade", tag))
						m.mu.Unlock()
						return
					}
				}
			}
		}
		<-ticker.C
	}
}

// HandleHAUpgrade processes POST /api/ha/upgrade on a Passive node, validating the sealed request and
// queuing upgrade-request.json for the host systemd updater.
func (s *Service) HandleHAUpgrade(sealed []byte) error {
	m := s.currentHA()
	if m == nil {
		return ErrNotFound
	}
	var req ha.UpgradePeerRequest
	if err := m.keys.Open(sealed, &req); err != nil {
		return ErrHAUnauthorized
	}
	now := s.now()
	if !withinSkew(now, req.SentAt) {
		return ErrHAUnauthorized
	}
	if s.haActive() {
		return ErrHAConflict
	}
	tag, err := ha.NormalizeUpgradeTag(req.Tag)
	if err != nil {
		return ErrHAUnauthorized
	}
	reqID := strings.TrimSpace(req.ID)
	if len(reqID) < 8 || len(reqID) > 64 {
		return ErrHAUnauthorized
	}
	sum := sha256.Sum256(sealed)
	key := hex.EncodeToString(sum[:])
	s.seenUpgradesMu.Lock()
	for k, seenAt := range s.seenUpgrades {
		if now.Sub(seenAt) > 2*ha.MaxClockSkew {
			delete(s.seenUpgrades, k)
		}
	}
	if _, dup := s.seenUpgrades[key]; dup {
		s.seenUpgradesMu.Unlock()
		return ErrHAUnauthorized
	}
	if len(s.seenUpgrades) >= maxSeenReplayEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, t := range s.seenUpgrades {
			if oldestKey == "" || t.Before(oldestAt) {
				oldestKey, oldestAt = k, t
			}
		}
		if oldestKey != "" {
			delete(s.seenUpgrades, oldestKey)
		}
	}
	s.seenUpgrades[key] = now
	s.seenUpgradesMu.Unlock()

	if !s.LocalUpgradeStatus().Ready {
		return errors.New("host updater is not installed on this Standby node")
	}
	if err := s.writeLocalUpgradeRequest(hostUpgradeRequest{
		ID:            reqID,
		Tag:           tag,
		FailoverFirst: false,
		RequestedAt:   now.Unix(),
		RequestedBy:   "peer",
	}); err != nil {
		return err
	}
	m.mu.Lock()
	m.recordEvent(now.Unix(), "config", fmt.Sprintf("Queued Standby upgrade to %s from Active peer", tag))
	m.mu.Unlock()
	s.log.Info("HA Standby upgrade queued by active peer", "id", reqID, "tag", tag)
	return nil
}
