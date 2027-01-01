package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/store"
)

const (
	defaultHAInterval  = 10 * time.Second
	haRolePollInterval = time.Second
	haVIPPollInterval  = 2 * time.Second
	haDebounce         = 400 * time.Millisecond
	haHTTPTimeout      = 15 * time.Second
	haVIPProbeTimeout  = 1200 * time.Millisecond
	maxHAEvents          = 30
	maxSeenReplayEntries = 1024
)

var (
	// ErrHAConflict is returned when a sync operation hits an incompatible HA node role (split-brain guard).
	ErrHAConflict = errors.New("HA role conflict")
	// ErrHAUnauthorized is returned when HA request signatures or envelopes fail verification.
	ErrHAUnauthorized = errors.New("unauthorized HA request")
)

// HAConfig configures native Go Active-Passive Warm-Standby replication.
type HAConfig struct {
	SelfURL         string
	PeerURL         string
	Secret          string
	Mode            string // ha.RoleAuto, ha.RoleActive, or ha.RolePassive
	RoleFile        string
	ConfigFile      string
	Source          string // "environment" or "ui"
	Interval        time.Duration
	TLSFingerprint  string
	VIPHost         string
	VIPOnly         bool
	AdminListenPort int
	AdminScheme     string // "https" (default) or "http"
	CertFingerprint func() string
	TLSPair         func() (cert, key []byte)
	SaveTLSPair     func(cert, key []byte) error
	HTTPClient      *http.Client
	VIPProbeFunc    func(ctx context.Context, vipHost string) bool
}

type persistedHAConfig struct {
	Enabled         bool   `json:"enabled"`
	SelfURL         string `json:"self_url,omitempty"`
	PeerURL         string `json:"peer_url"`
	Secret          string `json:"secret"`
	PrevSecret      string `json:"prev_secret,omitempty"`
	Mode            string `json:"mode"`
	IntervalSeconds int    `json:"interval_seconds"`
	TLSFingerprint  string `json:"tls_fingerprint,omitempty"`
	VIPHost         string `json:"vip_host,omitempty"`
	VIPOnly         bool   `json:"vip_only"`
}

type haManager struct {
	cfg            HAConfig
	keys           ha.Keys
	client         *http.Client
	vipClient      *http.Client
	wake           chan struct{}
	vipAlive       atomic.Bool
	learnedSelfURL string
	prevSecret     string

	syncMu       sync.Mutex
	rxMu         sync.Mutex
	mu           sync.Mutex
	role         string
	roleFails    int
	seenDisables map[string]time.Time
	vipFails     int
	epoch        string
	seq          uint64
	lastRxEpoch  string
	lastRxSeq    uint64
	lastRxSentAt int64
	bundleBytes  int
	inSync       bool
	lastSyncAt   time.Time
	lastSyncErr  string
	lastHash     string
	lastPeerHash string
	splitBrain   bool
	dirty        bool
	lastDirtyAt  time.Time
	lastTLS      [32]byte
	lastPeer     *ha.PeerSummary
	events       []ha.Event
}

func (s *Service) currentHA() *haManager {
	s.haMu.RLock()
	m := s.ha
	s.haMu.RUnlock()
	return m
}

func (s *Service) signalHAReload() {
	if s.haReload == nil {
		return
	}
	select {
	case s.haReload <- struct{}{}:
	default:
	}
}

func (s *Service) initHA() error {
	s.haReload = make(chan struct{}, 1)
	if s.opts.HA == nil {
		return nil
	}
	base := *s.opts.HA
	s.haOpts = &base

	effective, enabled, err := s.resolveInitialHAConfig(base)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	m, err := s.newHAManager(effective)
	if err != nil {
		return err
	}
	s.refreshVIPNow(m)
	m.recordEvent(s.now().Unix(), "config", fmt.Sprintf("HA Warm-Standby enabled (%s mode, role=%s, peer=%s)", m.cfg.Mode, m.role, m.cfg.PeerURL))
	s.haMu.Lock()
	s.ha = m
	s.haMu.Unlock()
	s.log.Info("HA Warm-Standby enabled", "mode", m.cfg.Mode, "role", m.role, "peer", m.cfg.PeerURL, "interval", m.cfg.Interval, "source", m.cfg.Source)
	return nil
}

func (s *Service) resolveInitialHAConfig(base HAConfig) (HAConfig, bool, error) {
	cfg := base
	if cfg.ConfigFile != "" {
		saved, err := s.loadHAConfigFile(cfg.ConfigFile)
		if err == nil {
			cfg.Source = "ui"
			if saved.SelfURL != "" {
				cfg.SelfURL = saved.SelfURL
			}
			if saved.PeerURL != "" {
				cfg.PeerURL = saved.PeerURL
			}
			if saved.Secret != "" {
				cfg.Secret = saved.Secret
			}
			if saved.Mode != "" {
				cfg.Mode = saved.Mode
			}
			if saved.IntervalSeconds > 0 {
				cfg.Interval = time.Duration(saved.IntervalSeconds) * time.Second
			}
			if saved.TLSFingerprint != "" || saved.Enabled {
				cfg.TLSFingerprint = saved.TLSFingerprint
			}
			if saved.VIPHost != "" {
				cfg.VIPHost = saved.VIPHost
				cfg.VIPOnly = saved.VIPOnly
			} else if saved.Enabled {
				cfg.VIPOnly = saved.VIPOnly
			}
			if !saved.Enabled {
				return cfg, false, nil
			}
			return cfg, true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return cfg, false, err
		}
	}
	if strings.TrimSpace(cfg.PeerURL) == "" {
		return cfg, false, nil
	}
	if cfg.Source == "" {
		cfg.Source = "environment"
	}
	return cfg, true, nil
}

func haFieldErr(field, code, detail string) error {
	return &ValidationError{Fields: map[string]string{field: code}, Detail: detail}
}

func (s *Service) newHAManager(cfg HAConfig) (*haManager, error) {
	cfg.SelfURL = strings.TrimRight(strings.TrimSpace(cfg.SelfURL), "/")
	if cfg.SelfURL != "" {
		selfParsed, err := url.Parse(cfg.SelfURL)
		if err != nil || (selfParsed.Scheme != "https" && selfParsed.Scheme != "http") || selfParsed.Host == "" {
			return nil, haFieldErr("self_url", "invalid", "Enter a valid http:// or https:// URL for this node.")
		}
	}
	cfg.PeerURL = strings.TrimRight(strings.TrimSpace(cfg.PeerURL), "/")
	if cfg.PeerURL == "" {
		return nil, haFieldErr("peer_url", "required", "Enter the peer node URL (for example https://192.168.100.110:8443).")
	}
	parsed, err := url.Parse(cfg.PeerURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, haFieldErr("peer_url", "invalid", "Enter a valid http:// or https:// URL.")
	}
	if cfg.SelfURL != "" && strings.EqualFold(cfg.SelfURL, cfg.PeerURL) {
		return nil, haFieldErr("peer_url", "invalid", "Peer node URL must differ from this node URL.")
	}
	if cfg.Mode == "" {
		cfg.Mode = ha.RoleAuto
	}
	switch cfg.Mode {
	case ha.RoleAuto, ha.RoleActive, ha.RolePassive:
	default:
		return nil, haFieldErr("mode", "invalid", fmt.Sprintf("invalid HA mode %q (want auto, active, or passive)", cfg.Mode))
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultHAInterval
	}
	if cfg.Interval < 2*time.Second || cfg.Interval > time.Hour {
		return nil, haFieldErr("interval_seconds", "invalid", "Sync interval must be between 2 and 3600 seconds.")
	}
	normFP, err := ha.NormalizeFingerprint(cfg.TLSFingerprint)
	if err != nil {
		return nil, haFieldErr("tls_fingerprint", "invalid", err.Error())
	}
	cfg.TLSFingerprint = normFP
	normVIP, err := ha.NormalizeVIPHost(cfg.VIPHost)
	if err != nil {
		return nil, haFieldErr("vip_host", "invalid", err.Error())
	}
	cfg.VIPHost = normVIP
	if cfg.VIPOnly && cfg.VIPHost == "" {
		return nil, haFieldErr("vip_host", "required", "Enter the cluster Virtual IP before requiring VIP-only login.")
	}
	if cfg.AdminListenPort <= 0 {
		cfg.AdminListenPort = 8443
	}
	if cfg.AdminScheme == "" {
		cfg.AdminScheme = "https"
	}
	keys, err := ha.DeriveKeys(cfg.Secret)
	if err != nil {
		return nil, haFieldErr("secret", "invalid", err.Error())
	}
	client := cfg.HTTPClient
	if client == nil {
		client = ha.HTTPClient(cfg.TLSFingerprint)
	}
	vipClient := &http.Client{
		Timeout: haVIPProbeTimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	m := &haManager{
		cfg:          cfg,
		keys:         keys,
		client:       client,
		vipClient:    vipClient,
		epoch:        newHAEpoch(),
		wake:         make(chan struct{}, 1),
		seenDisables: map[string]time.Time{},
	}
	m.role = m.readRoleLocked()
	return m, nil
}

func (m *haManager) readRoleLocked() string {
	switch m.cfg.Mode {
	case ha.RoleActive:
		return ha.RoleActive
	case ha.RolePassive:
		return ha.RolePassive
	}
	return readRoleFile(m.cfg.RoleFile)
}

func readRoleFile(path string) string {
	if path == "" {
		return ha.RolePassive
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ha.RolePassive
	}
	switch strings.ToLower(strings.TrimSpace(string(data))) {
	case ha.RoleActive:
		return ha.RoleActive
	default:
		return ha.RolePassive
	}
}

func (m *haManager) readRoleCachedLocked() string {
	switch m.cfg.Mode {
	case ha.RoleActive:
		return ha.RoleActive
	case ha.RolePassive:
		return ha.RolePassive
	}
	if m.cfg.RoleFile == "" {
		return ha.RolePassive
	}
	// Always read the tiny role file directly to avoid 1-second filesystem mtime truncation bugs.
	data, err := os.ReadFile(m.cfg.RoleFile)
	if err != nil {
		m.roleFails++
		// Retain previous role across up to 2 transient read errors before demoting to passive.
		if m.role != "" && m.roleFails <= 2 {
			return m.role
		}
		return ha.RolePassive
	}
	m.roleFails = 0
	switch strings.ToLower(strings.TrimSpace(string(data))) {
	case ha.RoleActive:
		return ha.RoleActive
	default:
		return ha.RolePassive
	}
}

func (m *haManager) recordEvent(at int64, kind, message string) {
	ev := ha.Event{At: at, Kind: kind, Message: message}
	m.events = append([]ha.Event{ev}, m.events...)
	if len(m.events) > maxHAEvents {
		m.events = m.events[:maxHAEvents]
	}
}

func (s *Service) haActive() bool {
	m := s.currentHA()
	if m == nil {
		return true
	}
	m.mu.Lock()
	role := m.readRoleCachedLocked()
	prev := m.role
	m.role = role
	m.mu.Unlock()
	if role != prev {
		s.onHARoleChanged(m, prev, role)
	}
	return role == ha.RoleActive
}

func (s *Service) onHARoleChanged(m *haManager, prev, next string) {
	s.log.Info("HA role changed", "from", prev, "to", next)
	now := s.now().Unix()
	m.mu.Lock()
	m.recordEvent(now, "role", fmt.Sprintf("Role changed from %s to %s", prev, next))
	if next == ha.RoleActive {
		// Give replicated active sessions a fresh IdleTimeout window after failover.
		s.activeSince.Store(now)
		m.epoch = newHAEpoch()
		m.seq = 0
		m.lastPeerHash = ""
		m.dirty = true
		m.lastPeer = nil
	}
	m.mu.Unlock()
	if next == ha.RoleActive {
		s.haWakeLocked()
		select {
		case s.directoryWake <- struct{}{}:
		default:
		}
	}
	if s.opts.HostRoutes != "" && s.opts.System != nil {
		go func() {
			s.mu.Lock()
			s.syncHostRoutesLocked()
			s.mu.Unlock()
		}()
	}
}

func (s *Service) haWakeLocked() {
	m := s.currentHA()
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dirty = true
	m.lastDirtyAt = s.now()
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// VIPRedirectHost returns the cluster Virtual IP and true only when VIP-only Web UI enforcement is enabled
// and the VIP is currently alive and reachable. If HA or keepalived breaks (VIP becomes unreachable), this returns false
// so administrators are never locked out of physical node IPs.
func (s *Service) VIPRedirectHost() (string, bool) {
	m := s.currentHA()
	if m == nil {
		return "", false
	}
	m.mu.Lock()
	host := m.cfg.VIPHost
	only := m.cfg.VIPOnly
	m.mu.Unlock()
	if !only || host == "" || !m.vipAlive.Load() {
		return "", false
	}
	return host, true
}

// SetVIPAliveForTest overrides cached VIP liveness in tests.
func (s *Service) SetVIPAliveForTest(alive bool) {
	if m := s.currentHA(); m != nil {
		m.vipAlive.Store(alive)
	}
}

func (s *Service) probeVIP(ctx context.Context, m *haManager) bool {
	m.mu.Lock()
	host := m.cfg.VIPHost
	port := m.cfg.AdminListenPort
	scheme := m.cfg.AdminScheme
	probeFn := m.cfg.VIPProbeFunc
	client := m.vipClient
	m.mu.Unlock()
	if host == "" {
		return false
	}
	if probeFn != nil {
		return probeFn(ctx, host)
	}
	if port <= 0 {
		port = 8443
	}
	if scheme == "" {
		scheme = "https"
	}
	target := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/healthz"
	probeCtx, cancel := context.WithTimeout(ctx, haVIPProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *Service) refreshVIPNow(m *haManager) {
	if m == nil {
		return
	}
	m.mu.Lock()
	host := m.cfg.VIPHost
	m.mu.Unlock()
	if host == "" {
		m.vipAlive.Store(false)
		return
	}
	ok := s.probeVIP(context.Background(), m)
	m.mu.Lock()
	if ok {
		m.vipFails = 0
		m.vipAlive.Store(true)
	} else {
		m.vipFails = 2
		m.vipAlive.Store(false)
	}
	m.mu.Unlock()
}

// HAActive reports whether this node is currently Active (or running standalone with HA disabled).
func (s *Service) HAActive() bool {
	return s.haActive()
}

// HAEnabled reports whether native HA replication is configured.
func (s *Service) HAEnabled() bool {
	return s.currentHA() != nil
}

// DBSnapshotForTest exports a consistent SQLite snapshot (used by cross-package tests).
func (s *Service) DBSnapshotForTest() ([]byte, error) {
	return s.db.Snapshot()
}

func (s *Service) haCounts() ha.ResourceCounts {
	var counts ha.ResourceCounts
	if err := s.db.Tx(func(tx *store.Tx) error {
		var err error
		counts, err = tx.HACounts()
		return err
	}); err != nil {
		return ha.ResourceCounts{}
	}
	return counts
}

func (s *Service) haCertFingerprint() string {
	if s.haOpts != nil && s.haOpts.CertFingerprint != nil {
		return s.haOpts.CertFingerprint()
	}
	if s.opts.System != nil {
		// Best-effort when CertFingerprint callback is absent (e.g. tests).
		return ""
	}
	return ""
}

// HAStatus returns a full snapshot of the current HA configuration, parity counters, peer status, and recent events.
func (s *Service) HAStatus() ha.Status {
	counts := s.haCounts()
	certFP := s.haCertFingerprint()
	encrypted := s.db.SecretsEncrypted()

	m := s.currentHA()
	if m == nil {
		roleFile := ""
		selfURL, peerURL, mode, tlsFP, vipHost := "", "", ha.RoleAuto, "", ""
		vipOnly, hasSecret := false, false
		intervalSec := int(defaultHAInterval / time.Second)
		configErr := ""
		if s.haOpts != nil {
			roleFile = s.haOpts.RoleFile
			if resolved, _, err := s.resolveInitialHAConfig(*s.haOpts); err == nil {
				selfURL = resolved.SelfURL
				peerURL = resolved.PeerURL
				if resolved.Mode != "" {
					mode = resolved.Mode
				}
				if resolved.Interval > 0 {
					intervalSec = int(resolved.Interval / time.Second)
				}
				tlsFP = resolved.TLSFingerprint
				vipHost = resolved.VIPHost
				vipOnly = resolved.VIPOnly
				hasSecret = strings.TrimSpace(resolved.Secret) != ""
			} else {
				hasSecret = strings.TrimSpace(s.haOpts.Secret) != ""
				if !errors.Is(err, os.ErrNotExist) {
					configErr = err.Error()
				}
			}
		}
		return ha.Status{
			Enabled:          false,
			Source:           "off",
			Mode:             mode,
			Role:             "active",
			SelfURL:          selfURL,
			PeerURL:          peerURL,
			IntervalSeconds:  intervalSec,
			TLSFingerprint:   tlsFP,
			VIPHost:          vipHost,
			VIPOnly:          vipOnly,
			HasSecret:        hasSecret,
			RoleFile:         roleFile,
			LastSyncError:    configErr,
			LocalCounts:      counts,
			CertFingerprint:  certFP,
			SecretsEncrypted: encrypted,
		}
	}

	// Refresh role via haActive() so any Active/Passive transition triggers onHARoleChanged().
	_ = s.haActive()

	s.mu.Lock()
	applyErr := s.applyError
	s.mu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	role := m.role
	if role == "" {
		role = ha.RolePassive
	}
	var lastAt int64
	if !m.lastSyncAt.IsZero() {
		lastAt = m.lastSyncAt.Unix()
	}
	var peerCopy *ha.PeerSummary
	if m.lastPeer != nil {
		pc := *m.lastPeer
		if m.lastPeer.Counts != nil {
			cc := *m.lastPeer.Counts
			pc.Counts = &cc
		}
		if m.lastPeer.Upgrade != nil {
			uc := *m.lastPeer.Upgrade
			pc.Upgrade = &uc
		}
		peerCopy = &pc
	}
	eventsCopy := append([]ha.Event(nil), m.events...)
	seq := m.seq
	if role != ha.RoleActive && m.lastRxSeq > 0 {
		seq = m.lastRxSeq
	}
	epoch := m.epoch
	if role != ha.RoleActive && m.lastRxEpoch != "" {
		epoch = m.lastRxEpoch
	}
	selfURL := m.cfg.SelfURL
	if selfURL == "" {
		selfURL = m.learnedSelfURL
	}
	return ha.Status{
		Enabled:          true,
		Source:           m.cfg.Source,
		Mode:             m.cfg.Mode,
		Role:             role,
		SelfURL:          selfURL,
		PeerURL:          m.cfg.PeerURL,
		IntervalSeconds:  int(m.cfg.Interval / time.Second),
		TLSFingerprint:   m.cfg.TLSFingerprint,
		VIPHost:          m.cfg.VIPHost,
		VIPOnly:          m.cfg.VIPOnly,
		VIPAlive:         m.vipAlive.Load(),
		HasSecret:        strings.TrimSpace(m.cfg.Secret) != "",
		RoleFile:         m.cfg.RoleFile,
		InSync:           m.inSync,
		LastSyncAt:       lastAt,
		LastSyncError:    m.lastSyncErr,
		LastHash:         m.lastHash,
		Seq:              seq,
		Epoch:            epoch,
		BundleBytes:      m.bundleBytes,
		ApplyError:       applyErr,
		SplitBrain:       m.splitBrain,
		LocalCounts:      counts,
		CertFingerprint:  certFP,
		SecretsEncrypted: encrypted,
		Peer:             peerCopy,
		Events:           eventsCopy,
	}
}

// ConfigureHA saves node-local HA configuration and hot-reloads replication without restarting Authway Server.
func (s *Service) ConfigureHA(by Actor, input ha.ConfigInput) (ha.Status, error) {
	return s.configureHA(by, input, true)
}

func (s *Service) configureHA(by Actor, input ha.ConfigInput, pushEnable bool) (ha.Status, error) {
	var base HAConfig
	if s.haOpts != nil {
		base = *s.haOpts
	}
	existing := s.currentHA()

	prevSecret := ""
	pendingPrevSecret := ""
	if existing != nil {
		prevSecret = existing.cfg.Secret
		existing.mu.Lock()
		pendingPrevSecret = existing.prevSecret
		existing.mu.Unlock()
	}
	if base.ConfigFile != "" {
		if saved, err := s.loadHAConfigFile(base.ConfigFile); err == nil {
			if prevSecret == "" && saved.Secret != "" {
				prevSecret = saved.Secret
			}
			if pendingPrevSecret == "" && saved.PrevSecret != "" {
				pendingPrevSecret = saved.PrevSecret
			}
		}
	}
	if prevSecret == "" {
		prevSecret = base.Secret
	}
	secret := strings.TrimSpace(input.Secret)
	if secret == "" {
		secret = prevSecret
	}

	if !input.Enabled {
		wasActive := existing != nil && s.haActive()
		selfURL := strings.TrimRight(strings.TrimSpace(input.SelfURL), "/")
		if selfURL == "" && existing != nil {
			existing.mu.Lock()
			selfURL = existing.cfg.SelfURL
			existing.mu.Unlock()
		}
		savedSecret := secret
		if input.ClearSecret {
			savedSecret = ""
		}
		if base.ConfigFile != "" {
			if err := s.saveHAConfigFile(base.ConfigFile, persistedHAConfig{
				Enabled:         false,
				SelfURL:         selfURL,
				PeerURL:         strings.TrimRight(strings.TrimSpace(input.PeerURL), "/"),
				Secret:          savedSecret,
				Mode:            strings.TrimSpace(input.Mode),
				IntervalSeconds: input.IntervalSeconds,
				TLSFingerprint:  strings.TrimSpace(input.TLSFingerprint),
				VIPHost:         strings.TrimSpace(input.VIPHost),
				VIPOnly:         input.VIPOnly,
			}); err != nil {
				return ha.Status{}, err
			}
		}
		var peerWarning string
		if wasActive {
			if err := s.sendHADisable(existing, input.ClearSecret); err != nil {
				peerWarning = "Peer node could not be notified (unreachable). Run Disable HA on the peer node once it comes back online."
			}
		}
		s.haMu.Lock()
		s.ha = nil
		s.haMu.Unlock()
		s.signalHAReload()

		s.mu.Lock()
		s.changeLocked(by, store.Event{Kind: "ha_changed", Detail: "disabled Warm-Standby HA replication"})
		s.mu.Unlock()
		s.log.Info("HA Warm-Standby disabled via web UI", "by", by.Username)
		st := s.HAStatus()
		st.PeerWarning = peerWarning
		return st, nil
	}

	selfURL := strings.TrimRight(strings.TrimSpace(input.SelfURL), "/")
	if selfURL == "" && existing != nil {
		existing.mu.Lock()
		selfURL = existing.cfg.SelfURL
		existing.mu.Unlock()
	}
	if selfURL == "" && base.ConfigFile != "" {
		if saved, err := s.loadHAConfigFile(base.ConfigFile); err == nil && saved.SelfURL != "" {
			selfURL = saved.SelfURL
		}
	}

	intervalSec := input.IntervalSeconds
	if intervalSec == 0 {
		intervalSec = int(defaultHAInterval / time.Second)
	}
	cfg := HAConfig{
		SelfURL:         selfURL,
		PeerURL:         input.PeerURL,
		Secret:          secret,
		Mode:            strings.TrimSpace(input.Mode),
		RoleFile:        base.RoleFile,
		ConfigFile:      base.ConfigFile,
		Source:          "ui",
		Interval:        time.Duration(intervalSec) * time.Second,
		TLSFingerprint:  input.TLSFingerprint,
		VIPHost:         input.VIPHost,
		VIPOnly:         input.VIPOnly,
		AdminListenPort: base.AdminListenPort,
		AdminScheme:     base.AdminScheme,
		CertFingerprint: base.CertFingerprint,
		TLSPair:         base.TLSPair,
		SaveTLSPair:     base.SaveTLSPair,
		VIPProbeFunc:    base.VIPProbeFunc,
	}
	// Preserve injected test HTTPClient only when fingerprint did not change and no pin was added/changed.
	if base.HTTPClient != nil && strings.TrimSpace(input.TLSFingerprint) == base.TLSFingerprint {
		cfg.HTTPClient = base.HTTPClient
	}
	m, err := s.newHAManager(cfg)
	if err != nil {
		return ha.Status{}, err
	}
	s.refreshVIPNow(m)
	if existing != nil {
		existing.mu.Lock()
		m.events = append([]ha.Event(nil), existing.events...)
		m.learnedSelfURL = existing.learnedSelfURL
		existing.mu.Unlock()
	}
	m.recordEvent(s.now().Unix(), "config", fmt.Sprintf("Configuration saved (%s mode, peer=%s, interval=%ds)", m.cfg.Mode, m.cfg.PeerURL, intervalSec))

	rotationAuthSecret := ""
	secretRotated := prevSecret != "" && m.cfg.Secret != prevSecret
	if secretRotated {
		rotationAuthSecret = prevSecret
	} else if pendingPrevSecret != "" && pendingPrevSecret != m.cfg.Secret {
		secretRotated = true
		rotationAuthSecret = pendingPrevSecret
	}

	var peerWarning string
	var retainedPrevSecret string
	if pushEnable && secretRotated {
		// Push rotated secret to peer before committing locally so a transient peer outage never loses prevSecret.
		if prevKeys, err := ha.DeriveKeys(rotationAuthSecret); err == nil {
			if err := s.sendHAEnable(m, prevKeys, m.cfg.Secret); err != nil {
				s.log.Debug("peer secret rotation push failed", "peer", m.cfg.PeerURL, "reason", err)
				retainedPrevSecret = rotationAuthSecret
				peerWarning = "Could not push the rotated HA secret to the peer node. Retry saving once the peer is reachable, or enter the new secret on the peer manually."
				m.mu.Lock()
				m.recordEvent(s.now().Unix(), "error", peerWarning)
				m.mu.Unlock()
			}
		}
	}
	m.prevSecret = retainedPrevSecret

	if base.ConfigFile != "" {
		if err := s.saveHAConfigFile(base.ConfigFile, persistedHAConfig{
			Enabled:         true,
			SelfURL:         m.cfg.SelfURL,
			PeerURL:         m.cfg.PeerURL,
			Secret:          m.cfg.Secret,
			PrevSecret:      m.prevSecret,
			Mode:            m.cfg.Mode,
			IntervalSeconds: intervalSec,
			TLSFingerprint:  m.cfg.TLSFingerprint,
			VIPHost:         m.cfg.VIPHost,
			VIPOnly:         m.cfg.VIPOnly,
		}); err != nil {
			return ha.Status{}, err
		}
	}

	s.haMu.Lock()
	s.ha = m
	s.haMu.Unlock()
	if pushEnable && !secretRotated {
		// If the peer had previously been disabled, bring it back up automatically.
		if err := s.sendHAEnable(m, m.keys, ""); err != nil {
			s.log.Debug("peer auto re-enable skipped", "peer", m.cfg.PeerURL, "reason", err)
		}
	}
	s.signalHAReload()

	s.mu.Lock()
	s.changeLocked(by, store.Event{Kind: "ha_changed", Detail: fmt.Sprintf("peer %s (%s mode, %ds interval)", m.cfg.PeerURL, m.cfg.Mode, intervalSec)})
	s.mu.Unlock()
	s.log.Info("HA Warm-Standby updated via web UI", "by", by.Username, "mode", m.cfg.Mode, "peer", m.cfg.PeerURL, "interval", m.cfg.Interval)
	st := s.HAStatus()
	st.PeerWarning = peerWarning
	return st, nil
}

func (s *Service) loadHAConfigFile(path string) (persistedHAConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return persistedHAConfig{}, err
	}
	var saved persistedHAConfig
	if err := json.Unmarshal(raw, &saved); err != nil {
		return persistedHAConfig{}, fmt.Errorf("read HA config %s: %w", path, err)
	}
	if saved.Secret != "" {
		opened, err := s.db.OpenValue(saved.Secret, "ha_secret")
		if err != nil {
			return persistedHAConfig{}, fmt.Errorf("decrypt HA secret in %s: %w", path, err)
		}
		saved.Secret = opened
	}
	if saved.PrevSecret != "" {
		opened, err := s.db.OpenValue(saved.PrevSecret, "ha_prev_secret")
		if err != nil {
			return persistedHAConfig{}, fmt.Errorf("decrypt previous HA secret in %s: %w", path, err)
		}
		saved.PrevSecret = opened
	}
	return saved, nil
}

func (s *Service) saveHAConfigFile(path string, cfg persistedHAConfig) error {
	if cfg.Secret != "" {
		cfg.Secret = s.db.SealValue(cfg.Secret, "ha_secret")
	}
	if cfg.PrevSecret != "" {
		cfg.PrevSecret = s.db.SealValue(cfg.PrevSecret, "ha_prev_secret")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// TestHAPeer probes the configured or proposed peer node, verifying TLS pinning, shared-secret HMAC, and role state.
func (s *Service) TestHAPeer(ctx context.Context, input ha.ConfigInput) (ha.TestResult, error) {
	existing := s.currentHA()
	peerURL := strings.TrimRight(strings.TrimSpace(input.PeerURL), "/")
	if peerURL == "" && existing != nil {
		peerURL = existing.cfg.PeerURL
	}
	parsed, err := url.Parse(peerURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return ha.TestResult{}, haFieldErr("peer_url", "invalid", "Enter a valid http:// or https:// URL.")
	}

	secret := strings.TrimSpace(input.Secret)
	if secret == "" && existing != nil {
		secret = existing.cfg.Secret
	}
	if secret == "" && s.haOpts != nil && s.haOpts.ConfigFile != "" {
		if saved, err := s.loadHAConfigFile(s.haOpts.ConfigFile); err == nil && saved.Secret != "" {
			secret = saved.Secret
		}
	}
	if secret == "" && s.haOpts != nil {
		secret = s.haOpts.Secret
	}
	keys, err := ha.DeriveKeys(secret)
	if err != nil {
		return ha.TestResult{}, haFieldErr("secret", "invalid", err.Error())
	}

	fpRaw := strings.TrimSpace(input.TLSFingerprint)
	if fpRaw == "" && existing != nil && input.PeerURL == "" {
		fpRaw = existing.cfg.TLSFingerprint
	}
	normFP, err := ha.NormalizeFingerprint(fpRaw)
	if err != nil {
		return ha.TestResult{}, haFieldErr("tls_fingerprint", "invalid", err.Error())
	}

	client := ha.HTTPClientWithSSRFGuard(normFP, true)
	if existing != nil && existing.client != nil && normFP == existing.cfg.TLSFingerprint && (peerURL == existing.cfg.PeerURL || existing.cfg.HTTPClient != nil) {
		client = existing.client
	}

	localHash := ""
	if existing != nil {
		existing.mu.Lock()
		localHash = existing.lastHash
		existing.mu.Unlock()
	}

	sealed, err := keys.Seal(&ha.CheckRequest{SentAt: s.now().Unix(), Hash: localHash})
	if err != nil {
		return ha.TestResult{}, err
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL+"/api/ha/check", bytes.NewReader(sealed))
	if err != nil {
		return ha.TestResult{}, err
	}
	ts, sig := keys.Sign(s.now(), http.MethodPost, "/api/ha/check", sealed)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(ha.HeaderTimestamp, ts)
	req.Header.Set(ha.HeaderSignature, sig)

	resp, err := client.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return ha.TestResult{OK: false, DurationMS: dur, Error: err.Error()}, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ha.TestResult{OK: false, DurationMS: dur, Error: err.Error()}, nil
	}

	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return ha.TestResult{
			OK:           false,
			DurationMS:   dur,
			Unauthorized: true,
			Error:        "Peer rejected HA authentication (check shared HA secret and clock sync within 60s).",
		}, nil
	case http.StatusConflict:
		callerActive := s.haActive()
		if !callerActive {
			// A Standby testing an Active peer legitimately receives 409 node_is_active after passing HMAC auth.
			return ha.TestResult{
				OK:         true,
				DurationMS: dur,
				Peer:       &ha.PeerSummary{Reachable: true, Role: ha.RoleActive, Healthy: true},
			}, nil
		}
		return ha.TestResult{
			OK:         false,
			DurationMS: dur,
			Conflict:   true,
			Error:      "Both this node and the peer currently report Active role (split-brain protection active).",
			Peer:       &ha.PeerSummary{Reachable: true, Role: ha.RoleActive},
		}, nil
	case http.StatusOK:
		var checkResp ha.CheckResponse
		if err := keys.Open(body, &checkResp); err != nil {
			return ha.TestResult{OK: false, DurationMS: dur, Error: fmt.Sprintf("Failed to decrypt peer response: %v", err)}, nil
		}
		if existing != nil && checkResp.CallerURL != "" {
			existing.mu.Lock()
			if existing.cfg.SelfURL == "" && !strings.EqualFold(checkResp.CallerURL, existing.cfg.PeerURL) {
				existing.learnedSelfURL = checkResp.CallerURL
			}
			existing.mu.Unlock()
		}
		return ha.TestResult{
			OK:         true,
			DurationMS: dur,
			Peer:       peerSummaryFromCheck(checkResp),
		}, nil
	default:
		return ha.TestResult{OK: false, DurationMS: dur, Error: fmt.Sprintf("Peer returned HTTP %d", resp.StatusCode)}, nil
	}
}

func peerSummaryFromCheck(resp ha.CheckResponse) *ha.PeerSummary {
	return &ha.PeerSummary{
		Reachable:       true,
		Role:            resp.Role,
		InSync:          resp.InSync,
		Healthy:         resp.Healthy,
		Hash:            resp.Hash,
		Counts:          resp.Counts,
		CertFingerprint: resp.CertFingerprint,
		Seq:             resp.Seq,
		LastSyncAt:      resp.LastSyncAt,
		ApplyError:      resp.ApplyError,
		Upgrade:         resp.Upgrade,
	}
}

// VerifyHARequest verifies HMAC headers and body digest on an incoming HA API request.
func (s *Service) VerifyHARequest(method, path, timestamp, sig string, body []byte) bool {
	m := s.currentHA()
	if m == nil {
		return false
	}
	return m.keys.Verify(s.now(), method, path, timestamp, sig, body)
}

func (s *Service) dormantHAConfig() (ha.Keys, HAConfig, bool) {
	if s.haOpts == nil || s.haOpts.ConfigFile == "" {
		return ha.Keys{}, HAConfig{}, false
	}
	resolved, _, err := s.resolveInitialHAConfig(*s.haOpts)
	if err != nil || strings.TrimSpace(resolved.Secret) == "" {
		return ha.Keys{}, HAConfig{}, false
	}
	keys, err := ha.DeriveKeys(resolved.Secret)
	if err != nil {
		return ha.Keys{}, HAConfig{}, false
	}
	return keys, resolved, true
}

// CanEnableHA reports whether HA is active or has a saved dormant configuration ready to re-enable.
func (s *Service) CanEnableHA() bool {
	if s.currentHA() != nil {
		return true
	}
	_, _, ok := s.dormantHAConfig()
	return ok
}

// VerifyHAEnableRequest verifies HMAC headers and body digest against either active HA keys or dormant saved HA keys.
func (s *Service) VerifyHAEnableRequest(method, path, timestamp, sig string, body []byte) bool {
	if m := s.currentHA(); m != nil {
		return m.keys.Verify(s.now(), method, path, timestamp, sig, body)
	}
	keys, _, ok := s.dormantHAConfig()
	if !ok {
		return false
	}
	return keys.Verify(s.now(), method, path, timestamp, sig, body)
}

func pairedPeerMode(localMode string) string {
	switch localMode {
	case ha.RoleActive:
		return ha.RolePassive
	case ha.RolePassive:
		return ha.RoleActive
	default:
		return ha.RoleAuto
	}
}

// PairHAPeer pushes HA settings to a standalone or dormant peer over its Admin API using ephemeral admin credentials,
// then configures this node and performs an initial sync so both nodes join HA in one step.
func (s *Service) PairHAPeer(ctx context.Context, by Actor, input ha.PairPeerInput) (ha.Status, error) {
	var base HAConfig
	if s.haOpts != nil {
		base = *s.haOpts
	}
	existing := s.currentHA()

	secret := strings.TrimSpace(input.Secret)
	if secret == "" && existing != nil {
		secret = existing.cfg.Secret
	}
	if secret == "" && base.ConfigFile != "" {
		if saved, err := s.loadHAConfigFile(base.ConfigFile); err == nil && saved.Secret != "" {
			secret = saved.Secret
		}
	}
	if secret == "" {
		secret = base.Secret
	}

	selfURL := strings.TrimRight(strings.TrimSpace(input.SelfURL), "/")
	if selfURL == "" {
		return ha.Status{}, haFieldErr("self_url", "required", "Enter this node's LAN URL (for example https://192.168.100.108:8443) so the peer node knows how to connect back.")
	}
	selfParsed, err := url.Parse(selfURL)
	if err != nil || (selfParsed.Scheme != "https" && selfParsed.Scheme != "http") || selfParsed.Host == "" {
		return ha.Status{}, haFieldErr("self_url", "invalid", "Enter a valid http:// or https:// URL for this node.")
	}
	peerURL := strings.TrimRight(strings.TrimSpace(input.PeerURL), "/")
	if peerURL == "" {
		return ha.Status{}, haFieldErr("peer_url", "required", "Enter the peer node URL (for example https://192.168.100.110:8443).")
	}
	peerURL, err = ha.ValidatePeerURL(peerURL, base.HTTPClient == nil, base.HTTPClient == nil)
	if err != nil {
		return ha.Status{}, haFieldErr("peer_url", "invalid", err.Error())
	}
	if strings.EqualFold(selfURL, peerURL) {
		return ha.Status{}, haFieldErr("peer_url", "invalid", "Peer node URL must differ from this node URL.")
	}
	if _, err := ha.DeriveKeys(secret); err != nil {
		return ha.Status{}, haFieldErr("secret", "invalid", err.Error())
	}
	normFP, err := ha.NormalizeFingerprint(input.TLSFingerprint)
	if err != nil {
		return ha.Status{}, haFieldErr("tls_fingerprint", "invalid", err.Error())
	}
	normVIP, err := ha.NormalizeVIPHost(input.VIPHost)
	if err != nil {
		return ha.Status{}, haFieldErr("vip_host", "invalid", err.Error())
	}
	if input.VIPOnly && normVIP == "" {
		return ha.Status{}, haFieldErr("vip_host", "required", "Enter the cluster Virtual IP before requiring VIP-only login.")
	}
	intervalSec := input.IntervalSeconds
	if intervalSec == 0 {
		intervalSec = int(defaultHAInterval / time.Second)
	}
	if intervalSec < 2 || intervalSec > 3600 {
		return ha.Status{}, haFieldErr("interval_seconds", "invalid", "Sync interval must be between 2 and 3600 seconds.")
	}

	peerUser := strings.TrimSpace(input.PeerUsername)
	if peerUser == "" {
		peerUser = by.Username
	}
	if peerUser == "" {
		return ha.Status{}, haFieldErr("peer_username", "required", "Enter the administrator username on the peer node.")
	}
	if input.PeerPassword == "" {
		return ha.Status{}, haFieldErr("peer_password", "required", "Enter the peer administrator's password to pair both nodes automatically.")
	}

	client := ha.HTTPClient(normFP)
	if base.HTTPClient != nil && strings.TrimSpace(input.TLSFingerprint) == base.TLSFingerprint {
		client = base.HTTPClient
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return ha.Status{}, err
	}
	pairClient := &http.Client{
		Timeout:       client.Timeout,
		Transport:     client.Transport,
		Jar:           jar,
		CheckRedirect: client.CheckRedirect,
	}

	doPeerJSON := func(method, path string, payload any) (int, map[string]any, error) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, peerURL+path, bytes.NewReader(raw))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "authway")
		resp, err := pairClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return resp.StatusCode, nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(body, &out)
		return resp.StatusCode, out, nil
	}

	loginPayload := map[string]any{
		"username": peerUser,
		"password": input.PeerPassword,
	}
	if code := strings.TrimSpace(input.PeerCode); code != "" {
		loginPayload["otp"] = code
	}
	loginStatus, loginResp, err := doPeerJSON(http.MethodPost, "/api/login", loginPayload)
	if err != nil {
		return ha.Status{}, haFieldErr("peer_url", "unreachable", fmt.Sprintf("Could not reach peer node at %s: %v", peerURL, err))
	}
	if loginStatus != http.StatusOK {
		errCode, _ := loginResp["error"].(string)
		switch errCode {
		case "otp_required":
			return ha.Status{}, haFieldErr("peer_code", "otp_required", "Peer administrator account has 2FA enabled; enter its 6-digit authenticator code.")
		case "invalid_otp", "invalid_code":
			return ha.Status{}, haFieldErr("peer_code", "invalid", "Peer rejected the 6-digit authenticator code.")
		case "too_many_attempts":
			return ha.Status{}, haFieldErr("peer_password", "too_many_attempts", "Too many failed login attempts on the peer node; wait and retry.")
		case "use_vip":
			return ha.Status{}, haFieldErr("peer_url", "invalid", "Peer redirected login to a Virtual IP; ensure HA is disabled on the peer or configure via its direct URL.")
		default:
			return ha.Status{}, haFieldErr("peer_password", "invalid", fmt.Sprintf("Peer rejected administrator login (%s, HTTP %d).", errCode, loginStatus))
		}
	}
	defer func() {
		_, _, _ = doPeerJSON(http.MethodPost, "/api/logout", map[string]any{})
	}()

	peerMode := pairedPeerMode(strings.TrimSpace(input.Mode))
	peerPutStatus, peerPutResp, err := doPeerJSON(http.MethodPut, "/api/ha", ha.ConfigInput{
		Enabled:         true,
		SelfURL:         peerURL,
		PeerURL:         selfURL,
		Secret:          secret,
		Mode:            peerMode,
		IntervalSeconds: intervalSec,
		TLSFingerprint:  s.haCertFingerprint(),
		VIPHost:         normVIP,
		VIPOnly:         input.VIPOnly && normVIP != "",
	})
	if err != nil {
		return ha.Status{}, haFieldErr("peer_url", "unreachable", fmt.Sprintf("Failed sending configuration to peer node: %v", err))
	}
	if peerPutStatus != http.StatusOK {
		errCode, _ := peerPutResp["error"].(string)
		if peerPutStatus == http.StatusForbidden {
			return ha.Status{}, haFieldErr("peer_username", "forbidden", "The peer account must have the Administrator role.")
		}
		return ha.Status{}, haFieldErr("peer_url", "invalid", fmt.Sprintf("Peer rejected HA settings (%s, HTTP %d).", errCode, peerPutStatus))
	}

	localInput := input.ConfigInput
	localInput.Enabled = true
	localInput.SelfURL = selfURL
	localInput.PeerURL = peerURL
	localInput.Secret = secret
	localInput.IntervalSeconds = intervalSec
	localInput.VIPHost = normVIP
	status, err := s.configureHA(by, localInput, false)
	if err != nil {
		return status, err
	}
	var syncWarn string
	if s.haActive() {
		if syncErr := s.SyncHANow(ctx); syncErr != nil {
			syncWarn = "Paired both nodes, but initial replication failed: " + syncErr.Error()
		}
	}
	st := s.HAStatus()
	if syncWarn != "" && st.PeerWarning == "" {
		st.PeerWarning = syncWarn
	}
	return st, nil
}

func (s *Service) runHA(ctx context.Context) {
	if s.haReload == nil {
		return
	}
	go s.runVIPProbe(ctx)

	roleTicker := time.NewTicker(haRolePollInterval)
	defer roleTicker.Stop()

	var (
		activeManager *haManager
		syncTicker    *time.Ticker
		syncC         <-chan time.Time
		wakeC         <-chan struct{}
	)
	resetWatch := func() {
		if syncTicker != nil {
			syncTicker.Stop()
			syncTicker = nil
			syncC = nil
		}
		activeManager = s.currentHA()
		if activeManager == nil {
			wakeC = nil
			return
		}
		syncTicker = time.NewTicker(activeManager.cfg.Interval)
		syncC = syncTicker.C
		wakeC = activeManager.wake
		if activeManager.cfg.VIPHost != "" {
			s.refreshVIPNow(activeManager)
		}
		if s.haActive() {
			s.syncHAOnce(ctx)
		}
	}
	resetWatch()
	defer func() {
		if syncTicker != nil {
			syncTicker.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.haReload:
			resetWatch()
		case <-roleTicker.C:
			if s.currentHA() != activeManager {
				resetWatch()
				continue
			}
			if activeManager != nil {
				s.haActive()
			}
		case <-syncC:
			if s.currentHA() != nil && s.haActive() {
				s.syncHAOnce(ctx)
			}
		case <-wakeC:
			// Coalesce burst mutations briefly before snapping & replicating.
			timer := time.NewTimer(haDebounce)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.haReload:
				timer.Stop()
				resetWatch()
				continue
			case <-timer.C:
			}
			if s.currentHA() != nil && s.haActive() {
				s.syncHAOnce(ctx)
			}
		}
	}
}

func (s *Service) runVIPProbe(ctx context.Context) {
	ticker := time.NewTicker(haVIPPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := s.currentHA()
			if cur == nil {
				continue
			}
			cur.mu.Lock()
			vipHost := cur.cfg.VIPHost
			cur.mu.Unlock()
			if vipHost == "" {
				cur.vipAlive.Store(false)
				continue
			}
			ok := s.probeVIP(ctx, cur)
			cur.mu.Lock()
			if ok {
				cur.vipFails = 0
				cur.vipAlive.Store(true)
			} else {
				cur.vipFails++
				if cur.vipFails >= 2 {
					cur.vipAlive.Store(false)
				}
			}
			cur.mu.Unlock()
		}
	}
}

// SyncHANow triggers one synchronous Active->Passive replication cycle (used by tests, UI, and promotions).
func (s *Service) SyncHANow(ctx context.Context) error {
	if s.currentHA() == nil {
		return ErrNotFound
	}
	if !s.haActive() {
		return ErrHAConflict
	}
	return s.syncHAOnce(ctx)
}

func (s *Service) buildHABundle(m *haManager) (ha.Bundle, error) {
	s.mu.Lock()
	if s.namesChanged {
		s.saveNamesLocked()
	}
	dbSnap, err := s.db.Snapshot()
	s.mu.Unlock()
	if err != nil {
		return ha.Bundle{}, err
	}
	var certPEM, keyPEM []byte
	if m.cfg.TLSPair != nil {
		certPEM, keyPEM = m.cfg.TLSPair()
	}
	m.mu.Lock()
	seq := m.seq
	epoch := m.epoch
	m.bundleBytes = len(dbSnap)
	vipHost := m.cfg.VIPHost
	vipOnly := m.cfg.VIPOnly
	m.mu.Unlock()
	var clusterVIP *ha.VIPClusterConfig
	if vipHost != "" || vipOnly {
		clusterVIP = &ha.VIPClusterConfig{Host: vipHost, Only: vipOnly}
	}
	bundle := ha.Bundle{
		Version:    1,
		SentAt:     s.now().Unix(),
		Epoch:      epoch,
		Seq:        seq,
		Database:   dbSnap,
		TLSCert:    certPEM,
		TLSKey:     keyPEM,
		ClusterVIP: clusterVIP,
	}
	bundle.Hash = bundle.ComputeHash()
	return bundle, nil
}

func (s *Service) syncHAOnce(ctx context.Context) error {
	m := s.currentHA()
	if m == nil {
		return ErrNotFound
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	bundle, err := s.buildHABundle(m)
	if err != nil {
		s.recordHASyncErr(m, err.Error(), false, nil)
		return err
	}

	checkResp, status, err := s.sendHACheck(ctx, m, bundle.Hash)
	if err != nil {
		s.recordHASyncErr(m, err.Error(), false, nil)
		return err
	}
	if status == http.StatusConflict || checkResp.Role == ha.RoleActive {
		msg := "peer also reports Active role; refusing replication to prevent split-brain"
		s.recordHASyncErr(m, msg, true, &ha.PeerSummary{Reachable: true, Role: ha.RoleActive})
		return ErrHAConflict
	}
	peer := peerSummaryFromCheck(checkResp)
	if checkResp.InSync && checkResp.Healthy {
		s.recordHASyncOK(m, bundle.Hash, bundle.Seq, peer, false)
		return nil
	}

	m.mu.Lock()
	m.seq++
	bundle.Seq = m.seq
	m.mu.Unlock()

	if status, err := s.sendHASync(ctx, m, &bundle); err != nil {
		split := status == http.StatusConflict
		var errPeer *ha.PeerSummary
		if split {
			errPeer = &ha.PeerSummary{Reachable: true, Role: ha.RoleActive}
		} else {
			errPeer = peer
		}
		s.recordHASyncErr(m, err.Error(), split, errPeer)
		return err
	}
	// After sending a fresh bundle, refresh check so peer summary reflects the newly applied seq/counts/hash.
	if updated, okStatus, err := s.sendHACheck(ctx, m, bundle.Hash); err == nil && okStatus == http.StatusOK {
		peer = peerSummaryFromCheck(updated)
	}
	s.recordHASyncOK(m, bundle.Hash, bundle.Seq, peer, true)
	return nil
}

func (s *Service) recordHASyncOK(m *haManager, hash string, seq uint64, peer *ha.PeerSummary, transferred bool) {
	now := s.now()
	m.mu.Lock()
	hadErr := m.lastSyncErr != "" || m.splitBrain
	prevHash := m.lastHash
	m.inSync = true
	m.lastSyncAt = now
	m.lastSyncErr = ""
	m.lastHash = hash
	m.lastPeerHash = hash
	m.splitBrain = false
	m.dirty = false
	m.prevSecret = ""
	m.lastPeer = peer
	if hadErr || transferred || prevHash != hash {
		countsNote := ""
		if peer != nil && peer.Counts != nil {
			countsNote = fmt.Sprintf(" (%d servers, %d users, %d peers)", peer.Counts.Servers, peer.Counts.Users, peer.Counts.Peers)
		}
		m.recordEvent(now.Unix(), "sync", fmt.Sprintf("Synchronized seq #%d with standby%s", seq, countsNote))
	}
	m.mu.Unlock()
	if hadErr {
		s.log.Info("HA replication synchronized with peer", "peer", m.cfg.PeerURL)
	}
}

func (s *Service) recordHASyncErr(m *haManager, msg string, splitBrain bool, peer *ha.PeerSummary) {
	now := s.now().Unix()
	m.mu.Lock()
	changed := m.lastSyncErr != msg || m.splitBrain != splitBrain
	m.inSync = false
	m.lastSyncErr = msg
	m.splitBrain = splitBrain
	if peer != nil {
		m.lastPeer = peer
	} else {
		m.lastPeer = &ha.PeerSummary{Reachable: false}
	}
	if changed {
		kind := "error"
		if splitBrain {
			kind = "split_brain"
		}
		m.recordEvent(now, kind, msg)
	}
	m.mu.Unlock()
	if changed {
		s.log.Warn("HA replication failed", "peer", m.cfg.PeerURL, "split_brain", splitBrain, "error", msg)
	}
}

func (s *Service) sendHACheck(ctx context.Context, m *haManager, hash string) (ha.CheckResponse, int, error) {
	reqPayload := ha.CheckRequest{SentAt: s.now().Unix(), Hash: hash, PeerURL: m.cfg.PeerURL}
	sealed, err := m.keys.Seal(&reqPayload)
	if err != nil {
		return ha.CheckResponse{}, 0, err
	}
	body, status, err := s.doHARequest(ctx, m, http.MethodPost, "/api/ha/check", sealed)
	if err != nil {
		return ha.CheckResponse{}, status, err
	}
	if status == http.StatusConflict {
		return ha.CheckResponse{Role: ha.RoleActive}, status, nil
	}
	if status != http.StatusOK {
		return ha.CheckResponse{}, status, fmt.Errorf("HA check HTTP %d", status)
	}
	var resp ha.CheckResponse
	if err := m.keys.Open(body, &resp); err != nil {
		return ha.CheckResponse{}, status, fmt.Errorf("decode HA check reply: %w", err)
	}
	if resp.CallerURL != "" {
		m.mu.Lock()
		if m.cfg.SelfURL == "" && !strings.EqualFold(resp.CallerURL, m.cfg.PeerURL) {
			m.learnedSelfURL = resp.CallerURL
		}
		m.mu.Unlock()
	}
	return resp, status, nil
}

func (s *Service) sendHASync(ctx context.Context, m *haManager, bundle *ha.Bundle) (int, error) {
	sealed, err := m.keys.Seal(bundle)
	if err != nil {
		return 0, err
	}
	body, status, err := s.doHARequest(ctx, m, http.MethodPost, "/api/ha/sync", sealed)
	if err != nil {
		return status, err
	}
	if status == http.StatusConflict {
		return status, errors.New("peer also reports Active role; refusing replication to prevent split-brain")
	}
	if status != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg == "" {
			return status, fmt.Errorf("HA sync HTTP %d", status)
		}
		return status, fmt.Errorf("HA sync HTTP %d: %s", status, msg)
	}
	return status, nil
}

func (s *Service) doHARequest(ctx context.Context, m *haManager, method, path string, sealed []byte) ([]byte, int, error) {
	return s.doHASignedRequest(ctx, m, m.keys, method, path, sealed)
}

func (s *Service) doHASignedRequest(ctx context.Context, m *haManager, keys ha.Keys, method, path string, sealed []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, m.cfg.PeerURL+path, bytes.NewReader(sealed))
	if err != nil {
		return nil, 0, err
	}
	ts, sig := keys.Sign(s.now(), method, path, sealed)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(ha.HeaderTimestamp, ts)
	req.Header.Set(ha.HeaderSignature, sig)
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func (s *Service) sendHADisable(m *haManager, clearSecret bool) error {
	if m == nil {
		return ErrNotFound
	}
	sealed, err := m.keys.Seal(&ha.DisableRequest{SentAt: s.now().Unix(), ClearSecret: clearSecret})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, status, err := s.doHARequest(ctx, m, http.MethodPost, "/api/ha/disable", sealed)
	if err != nil {
		s.log.Warn("could not notify peer of HA disable", "peer", m.cfg.PeerURL, "error", err)
		return err
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		s.log.Warn("peer rejected HA disable notice", "peer", m.cfg.PeerURL, "status", status)
		return fmt.Errorf("peer HA disable HTTP %d", status)
	}
	return nil
}

func (s *Service) sendHAEnable(m *haManager, authKeys ha.Keys, newSecret string) error {
	if m == nil {
		return ErrNotFound
	}
	m.mu.Lock()
	selfURL := m.cfg.SelfURL
	payload := ha.EnableRequest{
		SentAt:          s.now().Unix(),
		IntervalSeconds: int(m.cfg.Interval / time.Second),
		Mode:            pairedPeerMode(m.cfg.Mode),
		VIPHost:         m.cfg.VIPHost,
		VIPOnly:         m.cfg.VIPOnly,
		SelfURL:         m.cfg.PeerURL,
		PeerURL:         selfURL,
		NewSecret:       newSecret,
	}
	m.mu.Unlock()
	sealed, err := authKeys.Seal(&payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, status, err := s.doHASignedRequest(ctx, m, authKeys, http.MethodPost, "/api/ha/enable", sealed)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("peer HA enable HTTP %d", status)
	}
	return nil
}

// HandleHAEnable processes POST /api/ha/enable so re-enabling HA on one previously paired node automatically
// brings its disabled peer back online without requiring manual steps on both machines.
func (s *Service) HandleHAEnable(sealed []byte) error {
	existing := s.currentHA()
	keys, dormantCfg, hasDormant := s.dormantHAConfig()
	if existing != nil {
		keys = existing.keys
	} else if !hasDormant {
		return ErrNotFound
	}

	var req ha.EnableRequest
	if err := keys.Open(sealed, &req); err != nil {
		return ErrHAUnauthorized
	}
	now := s.now()
	if !withinSkew(now, req.SentAt) {
		return ErrHAUnauthorized
	}
	sum := sha256.Sum256(sealed)
	key := hex.EncodeToString(sum[:])
	s.seenEnablesMu.Lock()
	for k, seenAt := range s.seenEnables {
		if now.Sub(seenAt) > 2*ha.MaxClockSkew {
			delete(s.seenEnables, k)
		}
	}
	if _, dup := s.seenEnables[key]; dup {
		s.seenEnablesMu.Unlock()
		return ErrHAUnauthorized
	}
	if len(s.seenEnables) >= maxSeenReplayEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, t := range s.seenEnables {
			if oldestKey == "" || t.Before(oldestAt) {
				oldestKey, oldestAt = k, t
			}
		}
		if oldestKey != "" {
			delete(s.seenEnables, oldestKey)
		}
	}
	s.seenEnables[key] = now
	s.seenEnablesMu.Unlock()

	if existing != nil && s.haActive() {
		return ErrHAConflict
	}

	cfg := dormantCfg
	if existing != nil {
		cfg = existing.cfg
	} else if s.haOpts != nil {
		cfg.AdminListenPort = s.haOpts.AdminListenPort
		cfg.AdminScheme = s.haOpts.AdminScheme
		cfg.CertFingerprint = s.haOpts.CertFingerprint
		cfg.TLSPair = s.haOpts.TLSPair
		cfg.SaveTLSPair = s.haOpts.SaveTLSPair
		cfg.HTTPClient = s.haOpts.HTTPClient
		cfg.VIPProbeFunc = s.haOpts.VIPProbeFunc
	}
	cfg.Source = "ui"
	if req.IntervalSeconds >= 2 && req.IntervalSeconds <= 3600 {
		cfg.Interval = time.Duration(req.IntervalSeconds) * time.Second
	}
	if existing == nil && (req.Mode == ha.RoleAuto || req.Mode == ha.RoleActive || req.Mode == ha.RolePassive) {
		cfg.Mode = req.Mode
	}
	if nextSecret := strings.TrimSpace(req.NewSecret); nextSecret != "" {
		if _, err := ha.DeriveKeys(nextSecret); err == nil {
			cfg.Secret = nextSecret
		}
	}
	if req.VIPHost != "" {
		if normVIP, err := ha.NormalizeVIPHost(req.VIPHost); err == nil {
			cfg.VIPHost = normVIP
			cfg.VIPOnly = req.VIPOnly
		}
	} else if !req.VIPOnly {
		cfg.VIPHost = ""
		cfg.VIPOnly = false
	}
	if cfg.SelfURL == "" && req.SelfURL != "" && !strings.EqualFold(req.SelfURL, cfg.PeerURL) {
		cfg.SelfURL = req.SelfURL
	}
	if req.PeerURL != "" && cfg.PeerURL == "" {
		cfg.PeerURL = req.PeerURL
	}

	m, err := s.newHAManager(cfg)
	if err != nil {
		return err
	}
	s.refreshVIPNow(m)
	if existing != nil {
		existing.mu.Lock()
		m.events = append([]ha.Event(nil), existing.events...)
		m.learnedSelfURL = existing.learnedSelfURL
		existing.mu.Unlock()
	}
	m.recordEvent(now.Unix(), "config", fmt.Sprintf("Re-enabled by peer (%s mode, interval=%ds)", m.cfg.Mode, int(m.cfg.Interval/time.Second)))

	if cfg.ConfigFile != "" {
		if err := s.saveHAConfigFile(cfg.ConfigFile, persistedHAConfig{
			Enabled:         true,
			SelfURL:         m.cfg.SelfURL,
			PeerURL:         m.cfg.PeerURL,
			Secret:          m.cfg.Secret,
			Mode:            m.cfg.Mode,
			IntervalSeconds: int(m.cfg.Interval / time.Second),
			TLSFingerprint:  m.cfg.TLSFingerprint,
			VIPHost:         m.cfg.VIPHost,
			VIPOnly:         m.cfg.VIPOnly,
		}); err != nil {
			return err
		}
	}

	s.haMu.Lock()
	s.ha = m
	s.haMu.Unlock()
	s.signalHAReload()

	s.mu.Lock()
	s.eventLocked(store.Event{Kind: "ha_changed", Actor: "peer", Detail: "HA Warm-Standby re-enabled by peer"})
	s.mu.Unlock()
	s.log.Info("HA Warm-Standby re-enabled by peer", "peer", cfg.PeerURL, "mode", m.cfg.Mode)
	return nil
}

// HandleHADisable processes POST /api/ha/disable from the Active node so both nodes leave HA cleanly together.
func (s *Service) HandleHADisable(sealed []byte) error {
	m := s.currentHA()
	if m == nil {
		return ErrNotFound
	}
	var req ha.DisableRequest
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
	sum := sha256.Sum256(sealed)
	key := hex.EncodeToString(sum[:])
	m.mu.Lock()
	for k, seenAt := range m.seenDisables {
		if now.Sub(seenAt) > 2*ha.MaxClockSkew {
			delete(m.seenDisables, k)
		}
	}
	if _, dup := m.seenDisables[key]; dup {
		m.mu.Unlock()
		return ErrHAUnauthorized
	}
	if len(m.seenDisables) >= maxSeenReplayEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, t := range m.seenDisables {
			if oldestKey == "" || t.Before(oldestAt) {
				oldestKey, oldestAt = k, t
			}
		}
		if oldestKey != "" {
			delete(m.seenDisables, oldestKey)
		}
	}
	m.seenDisables[key] = now
	cfg := m.cfg
	selfURL := cfg.SelfURL
	m.mu.Unlock()

	retainedSecret := cfg.Secret
	if req.ClearSecret {
		retainedSecret = ""
	}
	if cfg.ConfigFile != "" {
		if err := s.saveHAConfigFile(cfg.ConfigFile, persistedHAConfig{
			Enabled:         false,
			SelfURL:         selfURL,
			PeerURL:         cfg.PeerURL,
			Secret:          retainedSecret,
			Mode:            cfg.Mode,
			IntervalSeconds: int(cfg.Interval / time.Second),
			TLSFingerprint:  cfg.TLSFingerprint,
			VIPHost:         cfg.VIPHost,
			VIPOnly:         cfg.VIPOnly,
		}); err != nil {
			return err
		}
	}
	s.haMu.Lock()
	s.ha = nil
	s.haMu.Unlock()
	s.signalHAReload()

	s.mu.Lock()
	s.eventLocked(store.Event{Kind: "ha_changed", Actor: "peer", Detail: "HA Warm-Standby disabled by active peer"})
	s.mu.Unlock()
	s.log.Info("HA Warm-Standby disabled by peer", "peer", cfg.PeerURL)
	return nil
}

// HandleHACheck handles POST /api/ha/check on a Passive node.
func (s *Service) HandleHACheck(sealed []byte) ([]byte, error) {
	m := s.currentHA()
	if m == nil {
		return nil, ErrNotFound
	}
	var req ha.CheckRequest
	if err := m.keys.Open(sealed, &req); err != nil {
		return nil, ErrHAUnauthorized
	}
	if !withinSkew(s.now(), req.SentAt) {
		return nil, ErrHAUnauthorized
	}
	if s.haActive() {
		return nil, ErrHAConflict
	}
	healthy := len(s.Health()) == 0
	counts := s.haCounts()
	certFP := s.haCertFingerprint()
	localUpg := s.LocalUpgradeStatus()
	s.mu.Lock()
	applyErr := s.applyError
	s.mu.Unlock()

	m.mu.Lock()
	if req.PeerURL != "" && m.cfg.SelfURL == "" && !strings.EqualFold(req.PeerURL, m.cfg.PeerURL) {
		m.learnedSelfURL = req.PeerURL
	}
	appliedHash := m.lastHash
	role := m.role
	callerURL := m.cfg.PeerURL
	seq := m.lastRxSeq
	var lastAt int64
	if !m.lastSyncAt.IsZero() {
		lastAt = m.lastSyncAt.Unix()
	}
	inSync := appliedHash != "" && subtle.ConstantTimeCompare([]byte(appliedHash), []byte(req.Hash)) == 1
	m.mu.Unlock()

	resp := ha.CheckResponse{
		Role:            role,
		InSync:          inSync,
		Healthy:         healthy,
		Hash:            appliedHash,
		Counts:          &counts,
		CertFingerprint: certFP,
		CallerURL:       callerURL,
		Seq:             seq,
		LastSyncAt:      lastAt,
		ApplyError:      applyErr,
		Upgrade:         &localUpg,
	}
	return m.keys.Seal(&resp)
}

// HandleHASync handles POST /api/ha/sync on a Passive node, hot-reloading DB, TLS, sessions, and firewall rules.
func (s *Service) HandleHASync(sealed []byte) error {
	m := s.currentHA()
	if m == nil {
		return ErrNotFound
	}
	m.rxMu.Lock()
	defer m.rxMu.Unlock()
	var bundle ha.Bundle
	if err := m.keys.Open(sealed, &bundle); err != nil {
		return ErrHAUnauthorized
	}
	if !withinSkew(s.now(), bundle.SentAt) {
		return ErrHAUnauthorized
	}
	if bundle.Hash == "" || subtle.ConstantTimeCompare([]byte(bundle.Hash), []byte(bundle.ComputeHash())) != 1 {
		return ErrHAUnauthorized
	}
	if s.haActive() {
		return ErrHAConflict
	}

	// Reject replayed older snapshots within the clock skew window.
	m.mu.Lock()
	replayed := (bundle.Epoch != "" && bundle.Epoch == m.lastRxEpoch && bundle.Seq <= m.lastRxSeq) ||
		(m.lastRxSentAt != 0 && bundle.SentAt < m.lastRxSentAt-1)
	m.mu.Unlock()
	if replayed {
		return ErrHAUnauthorized
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var prevAdmins []store.Admin
	prevAdminsErr := s.db.Tx(func(tx *store.Tx) error {
		var err error
		prevAdmins, err = tx.Admins()
		return err
	})
	if err := s.db.ReplaceFrom(bundle.Database); err != nil {
		m.mu.Lock()
		m.inSync = false
		m.lastSyncErr = err.Error()
		m.recordEvent(s.now().Unix(), "error", "Failed to apply replicated snapshot: "+err.Error())
		m.mu.Unlock()
		return err
	}
	if err := s.db.Tx(func(tx *store.Tx) error { return tx.EndOpenConnections() }); err != nil {
		s.log.Warn("can't close replicated open connections on standby", "error", err)
	}
	var tlsErr error
	if m.cfg.SaveTLSPair != nil && len(bundle.TLSCert) > 0 && len(bundle.TLSKey) > 0 {
		tlsStamp := sha256.Sum256(append(append([]byte{}, bundle.TLSCert...), bundle.TLSKey...))
		m.mu.Lock()
		sameTLS := tlsStamp == m.lastTLS
		m.mu.Unlock()
		if !sameTLS {
			if err := m.cfg.SaveTLSPair(bundle.TLSCert, bundle.TLSKey); err != nil {
				tlsErr = err
				s.log.Warn("can't save replicated TLS certificate", "error", err)
			} else {
				m.mu.Lock()
				m.lastTLS = tlsStamp
				m.mu.Unlock()
			}
		}
	}

	// Reload runtime caches and re-apply WireGuard + nftables state in place without restarting.
	s.loadUsedCodesLocked()
	s.failures = newLoginFailures()
	s.copies = map[int64]*copyTrack{}
	s.pendingTOTP = map[int64]pendingSecret{}
	s.challenges = challenges{}
	s.mismatches = map[int64]time.Time{}
	s.counters = map[int64]peerCounters{}
	s.learned = map[int64]*learnedPeer{}
	s.hostMu.Lock()
	s.hostAddresses = nil
	s.hostMu.Unlock()
	s.forgetStandInsLocked()
	s.forgetLookupsLocked(0)
	s.loadNamesLocked()
	s.cleanFirstPasswordLocked()
	if err := s.checkSessionsLocked(EndServerChanged); err != nil {
		s.log.Warn("can't check replicated sessions", "error", err)
	}
	s.directoryStatus, s.directorySynced = DirectoryStatus{}, time.Time{}
	s.activeSince.Store(s.now().Unix())
	var nextAdmins []store.Admin
	nextAdminsErr := s.db.Tx(func(tx *store.Tx) error {
		var err error
		nextAdmins, err = tx.Admins()
		return err
	})
	if prevAdminsErr != nil || nextAdminsErr != nil || !adminIdentitiesUnchanged(prevAdmins, nextAdmins) {
		s.generation++
	}
	s.applyLocked()

	counts := s.haCounts()
	now := s.now()
	vipUpdated := false
	var persistVIP *persistedHAConfig
	m.mu.Lock()
	if tlsErr != nil {
		m.inSync = false
		m.lastSyncErr = "TLS certificate sync failed: " + tlsErr.Error()
	} else {
		m.inSync = true
		m.lastSyncErr = ""
		m.lastHash = bundle.Hash
	}
	m.lastSyncAt = now
	m.lastRxEpoch = bundle.Epoch
	m.lastRxSeq = bundle.Seq
	m.lastRxSentAt = bundle.SentAt
	m.bundleBytes = len(bundle.Database)
	m.splitBrain = false
	if bundle.ClusterVIP != nil && (m.cfg.VIPHost != bundle.ClusterVIP.Host || m.cfg.VIPOnly != bundle.ClusterVIP.Only) {
		m.cfg.VIPHost = bundle.ClusterVIP.Host
		m.cfg.VIPOnly = bundle.ClusterVIP.Only
		vipUpdated = true
		if m.cfg.ConfigFile != "" {
			persistVIP = &persistedHAConfig{
				Enabled:         true,
				SelfURL:         m.cfg.SelfURL,
				PeerURL:         m.cfg.PeerURL,
				Secret:          m.cfg.Secret,
				Mode:            m.cfg.Mode,
				IntervalSeconds: int(m.cfg.Interval / time.Second),
				TLSFingerprint:  m.cfg.TLSFingerprint,
				VIPHost:         m.cfg.VIPHost,
				VIPOnly:         m.cfg.VIPOnly,
			}
		}
	}
	m.recordEvent(now.Unix(), "sync", fmt.Sprintf("Applied seq #%d (%d servers, %d users, %d peers)", bundle.Seq, counts.Servers, counts.Users, counts.Peers))
	m.mu.Unlock()
	if persistVIP != nil {
		if err := s.saveHAConfigFile(m.cfg.ConfigFile, *persistVIP); err != nil {
			s.log.Warn("can't save replicated VIP policy", "error", err)
		}
	}
	if vipUpdated {
		s.signalHAReload()
	}
	s.log.Info("HA Warm-Standby synchronized", "seq", bundle.Seq, "apply_error", s.applyError)
	return nil
}

func adminIdentitiesUnchanged(prev, next []store.Admin) bool {
	if len(prev) != len(next) {
		return false
	}
	byID := make(map[int64]store.Admin, len(next))
	for _, a := range next {
		byID[a.ID] = a
	}
	for _, old := range prev {
		cur, ok := byID[old.ID]
		if !ok || cur.Username != old.Username || cur.PasswordHash != old.PasswordHash || cur.Role != old.Role || cur.Disabled != old.Disabled || cur.TOTPSecret != old.TOTPSecret || cur.MustChangePassword != old.MustChangePassword {
			return false
		}
	}
	return true
}

func newHAEpoch() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func withinSkew(now time.Time, unixSec int64) bool {
	diff := now.Sub(time.Unix(unixSec, 0))
	if diff < 0 {
		diff = -diff
	}
	return diff <= ha.MaxClockSkew
}

// MarshalJSON-compatible error for admin API responses
func haErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrHAConflict):
		return "node_is_active"
	case errors.Is(err, ErrHAUnauthorized):
		return "unauthorized"
	default:
		data, _ := json.Marshal(err.Error())
		return string(data)
	}
}
