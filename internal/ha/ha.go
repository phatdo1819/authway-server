// Package ha provides authenticated, encrypted state-bundle transport and helpers for Active-Passive
// Warm-Standby high availability between two Authway Server instances.
package ha

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	RoleAuto    = "auto"
	RoleActive  = "active"
	RolePassive = "passive"

	HeaderTimestamp = "X-Authway-HA-Timestamp"
	HeaderSignature = "X-Authway-HA-Auth"

	MaxClockSkew   = 60 * time.Second
	MaxBundleBytes = 64 << 20
	MinSecretLen   = 16

	aadEnvelope = "authway-ha-v1"
)

var (
	ErrInvalidEnvelope = errors.New("invalid HA envelope")
	ErrStaleTimestamp  = errors.New("HA timestamp outside allowed skew")
)

// Keys holds separate HKDF-derived keys for request authentication and bundle AEAD encryption.
type Keys struct {
	authKey []byte
	encAEAD cipher.AEAD
}

// DeriveKeys derives independent HMAC and AES-256-GCM keys from the shared HA secret.
func DeriveKeys(secret string) (Keys, error) {
	if len(strings.TrimSpace(secret)) < MinSecretLen {
		return Keys{}, fmt.Errorf("HA secret must be at least %d characters", MinSecretLen)
	}
	authKey, err := hkdf.Key(sha256.New, []byte(secret), nil, "authway-ha-v1 auth", 32)
	if err != nil {
		return Keys{}, err
	}
	encKey, err := hkdf.Key(sha256.New, []byte(secret), nil, "authway-ha-v1 aes-256-gcm", 32)
	if err != nil {
		return Keys{}, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return Keys{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Keys{}, err
	}
	return Keys{authKey: authKey, encAEAD: aead}, nil
}

// Sign produces authentication headers for an HA HTTP request, binding method, path, timestamp, and body hash.
func (k Keys) Sign(now time.Time, method, path string, body []byte) (timestamp, sig string) {
	ts := strconv.FormatInt(now.Unix(), 10)
	return ts, k.mac(ts, method, path, body)
}

// Verify checks the authentication headers and body digest of an incoming HA HTTP request within MaxClockSkew.
func (k Keys) Verify(now time.Time, method, path, timestamp, sig string, body []byte) bool {
	ts, err := strconv.ParseInt(strings.TrimSpace(timestamp), 10, 64)
	if err != nil {
		return false
	}
	diff := now.Sub(time.Unix(ts, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkew {
		return false
	}
	got, err := hex.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(k.mac(strconv.FormatInt(ts, 10), method, path, body))
	if err != nil {
		return false
	}
	return hmac.Equal(got, expected)
}

func (k Keys) mac(ts, method, path string, body []byte) string {
	bodySum := sha256.Sum256(body)
	m := hmac.New(sha256.New, k.authKey)
	m.Write([]byte(ts))
	m.Write([]byte{'\n'})
	m.Write([]byte(method))
	m.Write([]byte{'\n'})
	m.Write([]byte(path))
	m.Write([]byte{'\n'})
	m.Write([]byte(hex.EncodeToString(bodySum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// Seal serializes, gzips, and AES-256-GCM encrypts v into a base64-encoded envelope.
func (k Keys) Seal(v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var compressed bytes.Buffer
	gz, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := gz.Write(plain); err != nil {
		gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	nonce := make([]byte, k.encAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := k.encAEAD.Seal(nonce, nonce, compressed.Bytes(), []byte(aadEnvelope))
	out := make([]byte, base64.StdEncoding.EncodedLen(len(sealed)))
	base64.StdEncoding.Encode(out, sealed)
	return out, nil
}

// Open verifies, decrypts, gunzips, and unmarshals an envelope created by Seal.
func (k Keys) Open(envelope []byte, dst any) error {
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(envelope)))
	n, err := base64.StdEncoding.Decode(raw, bytes.TrimSpace(envelope))
	if err != nil {
		return ErrInvalidEnvelope
	}
	raw = raw[:n]
	ns := k.encAEAD.NonceSize()
	if len(raw) <= ns {
		return ErrInvalidEnvelope
	}
	compressed, err := k.encAEAD.Open(nil, raw[:ns], raw[ns:], []byte(aadEnvelope))
	if err != nil {
		return ErrInvalidEnvelope
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return ErrInvalidEnvelope
	}
	defer gz.Close()
	plain, err := io.ReadAll(io.LimitReader(gz, MaxBundleBytes+1))
	if err != nil || len(plain) > MaxBundleBytes {
		return ErrInvalidEnvelope
	}
	if err := json.Unmarshal(plain, dst); err != nil {
		return ErrInvalidEnvelope
	}
	return nil
}

// VIPClusterConfig propagates cluster-wide Virtual IP Web UI enforcement settings from Active to Passive.
type VIPClusterConfig struct {
	Host string `json:"host"`
	Only bool   `json:"only"`
}

// Bundle is the replicated Warm-Standby state sent from Active to Passive.
type Bundle struct {
	Version    int               `json:"version"`
	SentAt     int64             `json:"sent_at"`
	Epoch      string            `json:"epoch"`
	Seq        uint64            `json:"seq"`
	Hash       string            `json:"hash"`
	Database   []byte            `json:"database"`
	TLSCert    []byte            `json:"tls_cert,omitempty"`
	TLSKey     []byte            `json:"tls_key,omitempty"`
	ClusterVIP *VIPClusterConfig `json:"cluster_vip,omitempty"`
}

// Hash computes a deterministic SHA-256 digest of the replicated database, TLS pair, and cluster VIP policy.
func (b *Bundle) ComputeHash() string {
	h := sha256.New()
	h.Write(b.Database)
	h.Write([]byte{0})
	h.Write(b.TLSCert)
	h.Write([]byte{0})
	h.Write(b.TLSKey)
	if b.ClusterVIP != nil {
		h.Write([]byte{0})
		h.Write([]byte(b.ClusterVIP.Host))
		h.Write([]byte{0})
		if b.ClusterVIP.Only {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ResourceCounts summarizes how many core Authway entities are persisted and replicated.
type ResourceCounts struct {
	Servers  int `json:"servers"`
	Users    int `json:"users"`
	Peers    int `json:"peers"`
	Sessions int `json:"sessions"`
	Admins   int `json:"admins"`
}

// Event describes a recent HA replication or role-transition milestone kept in memory.
type Event struct {
	At      int64  `json:"at"`
	Kind    string `json:"kind"` // role, sync, error, split_brain, config
	Message string `json:"message"`
}

// CheckRequest asks Passive whether its applied bundle matches Hash, and optionally advertises its own URL to Standby.
type CheckRequest struct {
	SentAt  int64  `json:"sent_at"`
	Hash    string `json:"hash"`
	PeerURL string `json:"peer_url,omitempty"`
}

// DisableRequest notifies a Passive peer that HA was disabled cluster-wide by an administrator.
type DisableRequest struct {
	SentAt      int64 `json:"sent_at"`
	ClearSecret bool  `json:"clear_secret,omitempty"`
}

// EnableRequest notifies a previously paired peer that HA was re-enabled by an administrator.
type EnableRequest struct {
	SentAt          int64  `json:"sent_at"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	Mode            string `json:"mode,omitempty"`
	VIPHost         string `json:"vip_host,omitempty"`
	VIPOnly         bool   `json:"vip_only"`
	SelfURL         string `json:"self_url,omitempty"`
	PeerURL         string `json:"peer_url,omitempty"`
	NewSecret       string `json:"new_secret,omitempty"`
}

// CheckResponse reports Passive's current role, sync state, container health, replicated counts, and CallerURL.
type CheckResponse struct {
	Role            string          `json:"role"`
	InSync          bool            `json:"in_sync"`
	Healthy         bool            `json:"healthy"`
	Hash            string          `json:"hash,omitempty"`
	Counts          *ResourceCounts `json:"counts,omitempty"`
	CertFingerprint string          `json:"cert_fingerprint,omitempty"`
	CallerURL       string          `json:"caller_url,omitempty"`
	Seq             uint64          `json:"seq,omitempty"`
	LastSyncAt      int64              `json:"last_sync_at,omitempty"`
	ApplyError      string             `json:"apply_error,omitempty"`
	Upgrade         *NodeUpgradeStatus `json:"upgrade,omitempty"`
}

// PeerSummary reflects the latest verified status received from the peer node.
type PeerSummary struct {
	Reachable       bool            `json:"reachable"`
	Role            string          `json:"role,omitempty"`
	InSync          bool            `json:"in_sync"`
	Healthy         bool            `json:"healthy"`
	Hash            string          `json:"hash,omitempty"`
	Counts          *ResourceCounts `json:"counts,omitempty"`
	CertFingerprint string          `json:"cert_fingerprint,omitempty"`
	Seq             uint64          `json:"seq,omitempty"`
	LastSyncAt      int64              `json:"last_sync_at,omitempty"`
	ApplyError      string             `json:"apply_error,omitempty"`
	Upgrade         *NodeUpgradeStatus `json:"upgrade,omitempty"`
}

// ConfigInput updates node-local Warm-Standby HA configuration from the Admin Web UI.
type ConfigInput struct {
	Enabled         bool   `json:"enabled"`
	SelfURL         string `json:"self_url,omitempty"`
	PeerURL         string `json:"peer_url"`
	Secret          string `json:"secret,omitempty"`
	Mode            string `json:"mode"`
	IntervalSeconds int    `json:"interval_seconds"`
	TLSFingerprint  string `json:"tls_fingerprint,omitempty"`
	VIPHost         string `json:"vip_host,omitempty"`
	VIPOnly         bool   `json:"vip_only"`
	ClearSecret     bool   `json:"clear_secret,omitempty"`
}

// PairPeerInput configures both the remote peer node (via its Admin API) and this node in one step.
type PairPeerInput struct {
	ConfigInput
	PeerUsername string `json:"peer_username,omitempty"`
	PeerPassword string `json:"peer_password,omitempty"`
	PeerCode     string `json:"peer_code,omitempty"`
}

// TestResult describes an on-demand connectivity and auth probe to a peer node.
type TestResult struct {
	OK           bool         `json:"ok"`
	DurationMS   int64        `json:"duration_ms"`
	Error        string       `json:"error,omitempty"`
	Conflict     bool         `json:"conflict,omitempty"`
	Unauthorized bool         `json:"unauthorized,omitempty"`
	Peer         *PeerSummary `json:"peer,omitempty"`
}

// Status summarizes HA configuration, local/peer resource parity, and replication state.
type Status struct {
	Enabled          bool           `json:"enabled"`
	Source           string         `json:"source,omitempty"` // off, environment, ui
	Mode             string         `json:"mode"`
	Role             string         `json:"role"`
	SelfURL          string         `json:"self_url,omitempty"`
	PeerURL          string         `json:"peer_url"`
	IntervalSeconds  int            `json:"interval_seconds"`
	TLSFingerprint   string         `json:"tls_fingerprint,omitempty"`
	VIPHost          string         `json:"vip_host,omitempty"`
	VIPOnly          bool           `json:"vip_only"`
	VIPAlive         bool           `json:"vip_alive"`
	HasSecret        bool           `json:"has_secret"`
	RoleFile         string         `json:"role_file,omitempty"`
	InSync           bool           `json:"in_sync"`
	LastSyncAt       int64          `json:"last_sync_at"`
	LastSyncError    string         `json:"last_sync_error"`
	LastHash         string         `json:"last_hash,omitempty"`
	Seq              uint64         `json:"seq,omitempty"`
	Epoch            string         `json:"epoch,omitempty"`
	BundleBytes      int            `json:"bundle_bytes,omitempty"`
	ApplyError       string         `json:"apply_error,omitempty"`
	SplitBrain       bool           `json:"split_brain"`
	LocalCounts      ResourceCounts `json:"local_counts"`
	CertFingerprint  string         `json:"cert_fingerprint,omitempty"`
	SecretsEncrypted bool           `json:"secrets_encrypted"`
	PeerWarning      string         `json:"peer_warning,omitempty"`
	Peer             *PeerSummary   `json:"peer,omitempty"`
	Events           []Event        `json:"events,omitempty"`
}

// NormalizeVIPHost validates an optional cluster Virtual IP or hostname (accepts CIDR like 192.168.100.250/24).
func NormalizeVIPHost(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", nil
	}
	if strings.Contains(text, "://") {
		return "", errors.New("enter only an IP address or hostname (without https://)")
	}
	if p, err := netip.ParsePrefix(text); err == nil {
		return p.Addr().String(), nil
	}
	if strings.ContainsAny(text, "/\\?# \t\r\n") {
		return "", errors.New("invalid Virtual IP or hostname")
	}
	if a, err := netip.ParseAddr(text); err == nil {
		return a.String(), nil
	}
	if len(text) > 253 || strings.Contains(text, ":") {
		return "", errors.New("enter a valid IP address or hostname without a port")
	}
	return strings.ToLower(text), nil
}

// NormalizeFingerprint validates and normalizes an optional 64-hex SHA-256 certificate fingerprint.
func NormalizeFingerprint(raw string) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
	norm = strings.ReplaceAll(norm, " ", "")
	if norm == "" {
		return "", nil
	}
	if _, err := hex.DecodeString(norm); err != nil || len(norm) != 64 {
		return "", errors.New("peer TLS fingerprint must be a 64-hex SHA-256 fingerprint")
	}
	return norm, nil
}

// IsBlockedPeerIP reports whether addr is unsuitable as an HA peer target (link-local/metadata,
// unspecified, multicast, or optionally loopback).
func IsBlockedPeerIP(addr netip.Addr, blockLoopback bool) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	if blockLoopback && addr.IsLoopback() {
		return true
	}
	return false
}

// ValidatePeerURL validates a peer URL against SSRF targets and optional HTTPS enforcement.
func ValidatePeerURL(raw string, requireHTTPS, blockLoopback bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("enter the peer node URL (for example https://192.168.100.110:8443)")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("enter a valid https:// URL without embedded credentials")
	}
	if requireHTTPS {
		if parsed.Scheme != "https" {
			return "", errors.New("peer URL must use https:// when sending administrator credentials")
		}
	} else if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("enter a valid http:// or https:// URL")
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return "", errors.New("peer URL is missing a host")
	}
	if blockLoopback && strings.EqualFold(host, "localhost") {
		return "", errors.New("peer URL cannot target localhost or loopback")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedPeerIP(addr, blockLoopback) {
			return "", errors.New("peer URL targets a blocked link-local, metadata, or loopback address")
		}
	}
	return trimmed, nil
}

// HTTPClient returns an HTTP client configured for HA node-to-node communication, with optional SHA-256 cert pinning.
func HTTPClient(pinnedHex string) *http.Client {
	return HTTPClientWithSSRFGuard(pinnedHex, false)
}

// HTTPClientWithSSRFGuard returns an HA HTTP client that validates resolved IPs before dialing.
func HTTPClientWithSSRFGuard(pinnedHex string, blockLoopback bool) *http.Client {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// HA nodes on a LAN commonly use self-signed certificates whose SANs exclude physical peer IPs.
		// Every HA payload and response is authenticated and encrypted end-to-end with the shared HA secret;
		// when a fingerprint pin is set, VerifyPeerCertificate additionally pins the exact leaf cert.
		InsecureSkipVerify: true,
	}
	if norm, err := NormalizeFingerprint(pinnedHex); err == nil && norm != "" {
		want, _ := hex.DecodeString(norm)
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("peer TLS certificate fingerprint mismatch")
			}
			return nil
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var allowed []netip.Addr
			for _, ip := range ips {
				if !IsBlockedPeerIP(ip, blockLoopback) {
					allowed = append(allowed, ip)
				}
			}
			if len(allowed) == 0 {
				return nil, errors.New("peer host resolved only to blocked link-local, metadata, or loopback addresses")
			}
			var lastErr error
			for _, ip := range allowed {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// UpgradeInput triggers a 1-click rolling cluster upgrade from the Admin Web UI.
type UpgradeInput struct {
	Tag string `json:"tag"`
}

// UpgradePeerRequest instructs a Passive peer to queue a host-side container upgrade.
type UpgradePeerRequest struct {
	SentAt int64  `json:"sent_at"`
	ID     string `json:"id"`
	Tag    string `json:"tag"`
}

// NodeUpgradeStatus reports whether the host systemd updater is installed and its latest upgrade state.
type NodeUpgradeStatus struct {
	Ready     bool   `json:"ready"`
	Repo      string `json:"repo,omitempty"`
	ID        string `json:"id,omitempty"`
	Phase     string `json:"phase,omitempty"` // idle, pulling, failing_over, restarting, verifying, completed, rolled_back, failed
	Tag       string `json:"tag,omitempty"`
	Image     string `json:"image,omitempty"`
	StartedAt int64  `json:"started_at,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	Message   string `json:"message,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ReleaseInfo reports the latest GitHub Release compared against the running server version.
type ReleaseInfo struct {
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	LatestTag       string `json:"latest_tag,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url,omitempty"`
	ReleaseName     string `json:"release_name,omitempty"`
	ReleaseNotes    string `json:"release_notes,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	CheckedAt       int64  `json:"checked_at,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ClusterUpgradeStatus combines the rolling upgrade orchestrator phase with both nodes' host updater statuses.
type ClusterUpgradeStatus struct {
	ID        string             `json:"id,omitempty"`
	Phase     string             `json:"phase"` // idle, upgrading_passive, syncing, failing_over, upgrading_local, completed, failed
	Tag       string             `json:"tag,omitempty"`
	StartedAt int64              `json:"started_at,omitempty"`
	UpdatedAt int64              `json:"updated_at,omitempty"`
	Message   string             `json:"message,omitempty"`
	Error     string             `json:"error,omitempty"`
	Local     NodeUpgradeStatus  `json:"local"`
	Peer      *NodeUpgradeStatus `json:"peer,omitempty"`
	Release   *ReleaseInfo       `json:"release,omitempty"`
}

// NormalizeUpgradeTag validates an image tag for host-side rolling upgrades (semver or "latest").
func NormalizeUpgradeTag(raw string) (string, error) {
	tag := strings.TrimSpace(raw)
	if tag == "" {
		return "", errors.New("enter a target version tag (for example 0.5.1 or latest)")
	}
	if tag == "latest" {
		return tag, nil
	}
	if len(tag) > 64 {
		return "", errors.New("version tag is too long")
	}
	check := strings.TrimPrefix(tag, "v")
	parts := strings.Split(check, ".")
	if len(parts) < 3 {
		return "", errors.New("enter a valid semantic version tag (for example 0.5.1) or latest")
	}
	for i := 0; i < 2; i++ {
		if parts[i] == "" {
			return "", errors.New("invalid semantic version tag")
		}
		for _, ch := range parts[i] {
			if ch < '0' || ch > '9' {
				return "", errors.New("invalid semantic version tag")
			}
		}
	}
	patchRest := strings.Join(parts[2:], ".")
	if patchRest == "" || patchRest[0] < '0' || patchRest[0] > '9' {
		return "", errors.New("invalid semantic version tag")
	}
	for _, ch := range patchRest {
		ok := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '.' || ch == '-'
		if !ok {
			return "", errors.New("version tag contains invalid characters")
		}
	}
	// GHCR images built by image.yml publish semver tags without a leading "v" (e.g. 0.5.1 from v0.5.1).
	return check, nil
}

// CompareSemver compares two semantic versions (with optional leading "v" and prerelease suffix).
// Returns (-1, true) if a < b, (0, true) if a == b, (1, true) if a > b, or (0, false) if either is not semver.
func CompareSemver(a, b string) (int, bool) {
	pa, preA, okA := parseSemver(a)
	pb, preB, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1, true
		}
		if pa[i] > pb[i] {
			return 1, true
		}
	}
	if preA == preB {
		return 0, true
	}
	// A release without prerelease suffix is newer than one with a prerelease suffix (e.g. 0.5.1 > 0.5.1-rc1).
	if preA == "" {
		return 1, true
	}
	if preB == "" {
		return -1, true
	}
	if preA < preB {
		return -1, true
	}
	return 1, true
}

func parseSemver(raw string) ([3]int, string, bool) {
	var nums [3]int
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if s == "" {
		return nums, "", false
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return nums, "", false
	}
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" || len(parts[i]) > 9 {
			return nums, "", false
		}
		v := 0
		for _, ch := range parts[i] {
			if ch < '0' || ch > '9' {
				return nums, "", false
			}
			v = v*10 + int(ch-'0')
		}
		nums[i] = v
	}
	return nums, pre, true
}
