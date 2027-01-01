package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
)

type haRoundTripper struct {
	target *Service
}

func (rt *haRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if !rt.target.VerifyHARequest(r.Method, r.URL.Path, r.Header.Get(ha.HeaderTimestamp), r.Header.Get(ha.HeaderSignature), body) &&
		!(r.URL.Path == "/api/ha/enable" && rt.target.VerifyHAEnableRequest(r.Method, r.URL.Path, r.Header.Get(ha.HeaderTimestamp), r.Header.Get(ha.HeaderSignature), body)) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	}
	switch r.URL.Path {
	case "/api/ha/check":
		out, err := rt.target.HandleHACheck(body)
		switch err {
		case nil:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(out))}, nil
		case ErrHAConflict:
			return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(bytes.NewReader([]byte(`{"error":"node_is_active"}`)))}, nil
		case ErrHAUnauthorized:
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		default:
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(bytes.NewReader([]byte(err.Error())))}, nil
		}
	case "/api/ha/sync":
		err := rt.target.HandleHASync(body)
		switch err {
		case nil:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(`{"status":"ok"}`)))}, nil
		case ErrHAConflict:
			return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(bytes.NewReader([]byte(`{"error":"node_is_active"}`)))}, nil
		case ErrHAUnauthorized:
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		default:
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(bytes.NewReader([]byte(err.Error())))}, nil
		}
	case "/api/ha/disable":
		err := rt.target.HandleHADisable(body)
		switch err {
		case nil:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(`{"status":"ok"}`)))}, nil
		case ErrHAUnauthorized:
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		default:
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(bytes.NewReader([]byte(err.Error())))}, nil
		}
	case "/api/ha/enable":
		err := rt.target.HandleHAEnable(body)
		switch err {
		case nil:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(`{"status":"ok"}`)))}, nil
		case ErrNotFound:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader([]byte(`{"error":"not_found"}`)))}, nil
		case ErrHAConflict:
			return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(bytes.NewReader([]byte(`{"error":"node_is_active"}`)))}, nil
		case ErrHAUnauthorized:
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		default:
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(bytes.NewReader([]byte(err.Error())))}, nil
		}
	default:
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	}
}

func TestHAWarmStandbyReplicationAndFailover(t *testing.T) {
	secretsKey := bytes.Repeat([]byte{9}, store.SecretsKeySize)
	haSecret := "shared-ha-test-secret-32-bytes!!"
	clk := &clock{now: time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)}

	openNode := func(roleFile, initRole string, tlsCert, tlsKey *[]byte) (*Service, *network.Fake) {
		dir := t.TempDir()
		db, err := store.Open(filepath.Join(dir, "authway.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if _, err := db.UseSecretsKey(secretsKey); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(roleFile, []byte(initRole+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fake := network.NewFake()
		cfg := &HAConfig{
			PeerURL:  "https://peer.local:8443",
			Secret:   haSecret,
			Mode:     ha.RoleAuto,
			RoleFile: roleFile,
			TLSPair: func() ([]byte, []byte) {
				return *tlsCert, *tlsKey
			},
			SaveTLSPair: func(c, k []byte) error {
				*tlsCert = append([]byte(nil), c...)
				*tlsKey = append([]byte(nil), k...)
				return nil
			},
		}
		s, err := New(db, fake, Options{
			LoginPort: 8181, PublicHost: "vpn.example.com", Now: clk.Now,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			HA:  cfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s, fake
	}

	dirRoles := t.TempDir()
	role1 := filepath.Join(dirRoles, "role1")
	role2 := filepath.Join(dirRoles, "role2")

	cert1, key1 := []byte("CERT-ACTIVE"), []byte("KEY-ACTIVE")
	cert2, key2 := []byte("CERT-OLD"), []byte("KEY-OLD")

	active, _ := openNode(role1, ha.RoleActive, &cert1, &key1)
	passive, passiveNet := openNode(role2, ha.RolePassive, &cert2, &key2)

	active.ha.client = &http.Client{Transport: &haRoundTripper{target: passive}}
	passive.ha.client = &http.Client{Transport: &haRoundTripper{target: active}}

	if _, err := active.EnsureAdmin("admin", "Admin password 1"); err != nil {
		t.Fatal(err)
	}
	server, err := active.CreateServer(testActor, ServerInput{
		Name: "Office", Enabled: true, PublicHost: "vpn.example.com", ListenPort: 51820,
		Network: "10.8.0.0/24", Networks: []string{"192.168.1.0/24"}, AuthMode: store.AuthPassword,
		SessionTimeout: DefaultTimeout, Keepalive: DefaultKeepalive, LockEndpoint: store.LockStrict,
	})
	if err != nil {
		t.Fatal(err)
	}
	user, err := active.CreateUser(testActor, UserInput{Username: "alice", Password: "User password 1"})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := active.CreatePeer(testActor, server.ID, PeerInput{Name: "laptop", Enabled: true, UserID: user.ID})
	if err != nil {
		t.Fatal(err)
	}

	// Open an active VPN session on Active before failover.
	peerAddr := netip.MustParseAddr(peer.Address)
	ans := active.Login(peerAddr, "10.8.0.1", LoginRequest{Username: "alice", Password: "User password 1"})
	if ans.Status != 200 {
		t.Fatalf("active login failed: %+v", ans)
	}

	// Replicate Active -> Passive natively in Go.
	if err := active.SyncHANow(context.Background()); err != nil {
		t.Fatalf("SyncHANow: %v", err)
	}

	// Verify Passive hot-reloaded the server, peer, active session, firewall gate, and TLS certificate without restarting.
	if !bytes.Equal(cert2, cert1) || !bytes.Equal(key2, key1) {
		t.Fatalf("TLS not synced: cert=%q key=%q", cert2, key2)
	}
	pServers, err := passive.Servers()
	if err != nil || len(pServers) != 1 || pServers[0].Name != "Office" {
		t.Fatalf("passive servers after sync: %+v (%v)", pServers, err)
	}
	pSessions, err := passive.OpenSessions()
	if err != nil || len(pSessions) != 1 || pSessions[0].Username != "alice" {
		t.Fatalf("passive open sessions after sync: %+v (%v)", pSessions, err)
	}
	if !passiveNet.Open("wg0", peerAddr) {
		t.Fatal("expected passive firewall to have replicated active session open")
	}

	// Capture an older bundle at T0, then sync a newer change (carol) still at T0, and verify anti-replay rejects the older Seq within MaxClockSkew.
	olderBundle, err := active.buildHABundle(active.currentHA())
	if err != nil {
		t.Fatalf("buildHABundle: %v", err)
	}
	olderSealed, err := active.ha.keys.Seal(&olderBundle)
	if err != nil {
		t.Fatalf("Seal older bundle: %v", err)
	}
	if _, err := active.CreateUser(testActor, UserInput{Username: "carol", Password: "User password 3"}); err != nil {
		t.Fatal(err)
	}
	if err := active.SyncHANow(context.Background()); err != nil {
		t.Fatalf("second SyncHANow: %v", err)
	}
	st := active.HAStatus()
	if !st.InSync || st.SplitBrain {
		t.Fatalf("unexpected active HAStatus: %+v", st)
	}
	if st.LocalCounts.Servers != 1 || st.LocalCounts.Users != 2 || st.LocalCounts.Peers != 1 || st.LocalCounts.Sessions != 1 || st.LocalCounts.Admins != 1 {
		t.Fatalf("unexpected active LocalCounts: %+v", st.LocalCounts)
	}
	if st.Peer == nil || st.Peer.Counts == nil || st.Peer.Counts.Users != 2 || st.Peer.Counts.Peers != 1 || !st.Peer.InSync {
		t.Fatalf("unexpected Peer counts on active HAStatus: %+v", st.Peer)
	}
	if err := passive.HandleHASync(olderSealed); err != ErrHAUnauthorized {
		t.Fatalf("expected ErrHAUnauthorized for replayed older bundle within skew, got %v", err)
	}
	if usersAfterReplay, err := passive.Users(); err != nil || len(usersAfterReplay) != 2 {
		t.Fatalf("expected carol preserved after replay rejection, got %+v (%v)", usersAfterReplay, err)
	}

	// Even after IdleTimeout passes while Passive receives no handshakes, Passive Tick must NOT expire Active's session.
	clk.advance(IdleTimeout + time.Minute)
	passive.Tick()
	if pSessions, err := passive.OpenSessions(); err != nil || len(pSessions) != 1 {
		t.Fatalf("expected passive Tick not to expire replicated session, got %+v (%v)", pSessions, err)
	}

	// Split-brain protection: if Passive also claims Active, sync must fail with ErrHAConflict.
	if err := os.WriteFile(role2, []byte("active\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := active.SyncHANow(context.Background()); err != ErrHAConflict {
		t.Fatalf("expected ErrHAConflict on split-brain, got %v", err)
	}
	if st := active.HAStatus(); !st.SplitBrain {
		t.Fatal("expected SplitBrain=true on active HAStatus")
	}

	// Clean failover: demote Node 1 to passive; Node 2 becomes Active and its first Tick must still keep alice alive
	// (activeSince reset on promotion gives clients a fresh IdleTimeout window to re-handshake).
	if err := os.WriteFile(role1, []byte("passive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passive.Tick()
	if pSessions, err := passive.OpenSessions(); err != nil || len(pSessions) != 1 || pSessions[0].Username != "alice" {
		t.Fatalf("expected promoted Active to keep replicated session across first Tick, got %+v (%v)", pSessions, err)
	}

	if _, err := passive.CreateUser(testActor, UserInput{Username: "bob", Password: "User password 2"}); err != nil {
		t.Fatal(err)
	}
	if err := passive.SyncHANow(context.Background()); err != nil {
		t.Fatalf("reverse SyncHANow: %v", err)
	}
	users, err := active.Users()
	if err != nil || len(users) != 3 {
		t.Fatalf("expected Node 1 to receive bob from Node 2 (3 users total), got %+v (%v)", users, err)
	}

	// Verify TestHAPeer works cleanly from Standby against Active (409 node_is_active -> OK:true with role=active)
	// and rejects wrong secrets.
	probeOK, err := active.TestHAPeer(context.Background(), ha.ConfigInput{PeerURL: "https://peer.local:8443", Mode: ha.RoleAuto})
	if err != nil || !probeOK.OK || probeOK.Peer == nil || probeOK.Peer.Role != ha.RoleActive {
		t.Fatalf("unexpected passive->active TestHAPeer: %+v (%v)", probeOK, err)
	}
	probeBadSecret, err := active.TestHAPeer(context.Background(), ha.ConfigInput{PeerURL: "https://peer.local:8443", Secret: "wrong-secret-at-least-16"})
	if err != nil || probeBadSecret.OK || !probeBadSecret.Unauthorized {
		t.Fatalf("expected Unauthorized on wrong secret, got %+v (%v)", probeBadSecret, err)
	}

	// Verify ConfigureHA persists node-local config, keeps existing secret when omitted, and hot-reloads cleanly.
	active.haOpts.ConfigFile = filepath.Join(dirRoles, "ha-config.json")
	active.haOpts.HTTPClient = &http.Client{Transport: &haRoundTripper{target: passive}}
	configured, err := active.ConfigureHA(testActor, ha.ConfigInput{
		Enabled: true, PeerURL: "https://peer.local:8443", Mode: ha.RoleAuto, IntervalSeconds: 15,
	})
	if err != nil || !configured.Enabled || configured.IntervalSeconds != 15 || configured.Source != "ui" || !configured.HasSecret {
		t.Fatalf("unexpected ConfigureHA result: %+v (%v)", configured, err)
	}
	// Disabling HA on the currently Active node (passive) notifies Standby (active) too so both drop out of HA cleanly.
	active.haOpts.ConfigFile = filepath.Join(dirRoles, "ha-config.json")
	active.haOpts.HTTPClient = &http.Client{Transport: &haRoundTripper{target: passive}}
	passive.haOpts.ConfigFile = filepath.Join(dirRoles, "ha-config-peer.json")
	passive.haOpts.HTTPClient = &http.Client{Transport: &haRoundTripper{target: active}}

	// Save active's ConfigFile first with enabled:true so its secret is retained on disk when disabled.
	if _, err := active.ConfigureHA(testActor, ha.ConfigInput{
		Enabled: true, PeerURL: "https://peer.local:8443", Mode: ha.RoleAuto, IntervalSeconds: 15,
	}); err != nil {
		t.Fatalf("re-save standby before disable: %v", err)
	}
	disabled, err := passive.ConfigureHA(testActor, ha.ConfigInput{Enabled: false, PeerURL: "https://peer.local:8443"})
	if err != nil || disabled.Enabled {
		t.Fatalf("expected disabled HA on primary, got %+v (%v)", disabled, err)
	}
	if active.HAEnabled() {
		t.Fatal("expected peer standby to disable HA when notified by active")
	}

	// Re-enabling HA on the Active node automatically re-enables the dormant Standby peer and syncs cleanly without 404.
	reEnabled, err := passive.ConfigureHA(testActor, ha.ConfigInput{
		Enabled: true, PeerURL: "https://peer.local:8443", Mode: ha.RoleAuto, IntervalSeconds: 5, VIPHost: "192.0.2.250", VIPOnly: true,
	})
	if err != nil || !reEnabled.Enabled {
		t.Fatalf("expected re-enabled HA on primary, got %+v (%v)", reEnabled, err)
	}
	if !active.HAEnabled() {
		t.Fatal("expected dormant standby peer to auto-re-enable via /api/ha/enable")
	}
	if err := passive.SyncHANow(context.Background()); err != nil {
		t.Fatalf("SyncHANow immediately after re-enable: %v", err)
	}

	// Secret rotation on Active propagates to Standby using the prior key before switching, keeping sync working.
	rotated, err := passive.ConfigureHA(testActor, ha.ConfigInput{
		Enabled: true, PeerURL: "https://peer.local:8443", Secret: "rotated-secret-value-at-least-16", Mode: ha.RoleAuto, IntervalSeconds: 5, VIPHost: "192.0.2.250", VIPOnly: true,
	})
	if err != nil || rotated.PeerWarning != "" {
		t.Fatalf("unexpected secret rotation result: %+v (%v)", rotated, err)
	}
	if err := passive.SyncHANow(context.Background()); err != nil {
		t.Fatalf("SyncHANow after secret rotation: %v", err)
	}

	// Re-enabling after disable with local Passive mode promotes the dormant Peer to Active cleanly.
	if _, err := passive.ConfigureHA(testActor, ha.ConfigInput{Enabled: false, PeerURL: "https://peer.local:8443"}); err != nil {
		t.Fatal(err)
	}
	if _, err := passive.ConfigureHA(testActor, ha.ConfigInput{
		Enabled: true, PeerURL: "https://peer.local:8443", Mode: ha.RolePassive, IntervalSeconds: 5,
	}); err != nil {
		t.Fatal(err)
	}
	if active.HAStatus().Mode != ha.RoleActive || !active.HAEnabled() {
		t.Fatalf("expected peer promoted to active mode, got %+v", active.HAStatus())
	}

	// Disabling HA while peer is unreachable returns a non-empty PeerWarning instead of failing silently.
	active.currentHA().client = &http.Client{Transport: failingTransport{}}
	warnDisabled, err := active.ConfigureHA(testActor, ha.ConfigInput{Enabled: false, PeerURL: "https://peer.local:8443"})
	if err != nil || warnDisabled.PeerWarning == "" {
		t.Fatalf("expected PeerWarning when peer unreachable during disable, got %+v (%v)", warnDisabled, err)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}
