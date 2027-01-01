package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phatdo1819/authway-server/internal/core"
	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/system"
)

func TestHARoutesAndSystemStatus(t *testing.T) {
	secretsKey := bytes.Repeat([]byte{3}, store.SecretsKeySize)
	haSecret := "admin-ha-test-secret-32-bytes!!!"
	now := time.Unix(1700000000, 0).UTC()

	newNode := func(role string) (*core.Service, http.Handler, string) {
		dir := t.TempDir()
		db, err := store.Open(filepath.Join(dir, "authway.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if _, err := db.UseSecretsKey(secretsKey); err != nil {
			t.Fatal(err)
		}
		roleFile := filepath.Join(dir, "ha-role")
		if err := os.WriteFile(roleFile, []byte(role+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ring := system.NewLogRing()
		log := slog.New(ring.Handler(slog.NewTextHandler(io.Discard, nil)))
		monitor := system.New(system.Options{Probe: system.Simulated(), Version: "0.5.0", Log: ring, Now: func() time.Time { return now }})
		service, err := core.New(db, network.NewFake(), core.Options{
			PublicHost: "vpn.example.com",
			Log:        log,
			System:     monitor,
			Now:        func() time.Time { return now },
			HA: &core.HAConfig{
				PeerURL:  "https://peer.local:8443",
				Secret:   haSecret,
				Mode:     ha.RoleAuto,
				RoleFile: roleFile,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return service, New(service, Options{Log: log}).Handler(), roleFile
	}

	active, activeH, _ := newNode(ha.RoleActive)
	passive, passiveH, passiveRoleFile := newNode(ha.RolePassive)

	if _, err := active.EnsureAdmin("admin", "Admin password 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := active.CreateUser(core.Actor{ID: 1, Username: "admin"}, core.UserInput{Username: "alice", Password: "User password 1"}); err != nil {
		t.Fatal(err)
	}

	keys, err := ha.DeriveKeys(haSecret)
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated HA check/sync must return 401.
	w := httptest.NewRecorder()
	passiveH.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/ha/check", bytes.NewReader([]byte("bad"))))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/ha/check: %d, want 401", w.Code)
	}

	// Build a valid sealed check request against Passive.
	snap, err := active.DBSnapshotForTest()
	if err != nil {
		t.Fatal(err)
	}
	bundle := ha.Bundle{Version: 1, SentAt: now.Unix(), Epoch: "e1", Seq: 1, Database: snap}
	bundle.Hash = bundle.ComputeHash()

	checkReq, err := keys.Seal(&ha.CheckRequest{SentAt: now.Unix(), Hash: bundle.Hash})
	if err != nil {
		t.Fatal(err)
	}
	ts, sig := keys.Sign(now, http.MethodPost, "/api/ha/check", checkReq)
	req := httptest.NewRequest(http.MethodPost, "/api/ha/check", bytes.NewReader(checkReq))
	req.Header.Set(ha.HeaderTimestamp, ts)
	req.Header.Set(ha.HeaderSignature, sig)
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("authenticated /api/ha/check: %d %s", w.Code, w.Body.String())
	}
	var checkResp ha.CheckResponse
	if err := keys.Open(w.Body.Bytes(), &checkResp); err != nil {
		t.Fatalf("open check response: %v", err)
	}
	if checkResp.Role != ha.RolePassive || checkResp.InSync {
		t.Fatalf("unexpected initial check response: %+v", checkResp)
	}

	// Sync sealed bundle over HTTP handler -> 200 and Passive reflects alice.
	sealedBundle, err := keys.Seal(&bundle)
	if err != nil {
		t.Fatal(err)
	}
	ts2, sig2 := keys.Sign(now, http.MethodPost, "/api/ha/sync", sealedBundle)
	req2 := httptest.NewRequest(http.MethodPost, "/api/ha/sync", bytes.NewReader(sealedBundle))
	req2.Header.Set(ha.HeaderTimestamp, ts2)
	req2.Header.Set(ha.HeaderSignature, sig2)
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, req2)
	if w.Code != http.StatusOK {
		t.Fatalf("/api/ha/sync: %d %s", w.Code, w.Body.String())
	}
	users, err := passive.Users()
	if err != nil || len(users) != 1 || users[0].Username != "alice" {
		t.Fatalf("passive users after HTTP /api/ha/sync: %+v (%v)", users, err)
	}

	// /api/ha/check against an Active node returns 409 conflict (split-brain protection).
	reqActive := httptest.NewRequest(http.MethodPost, "/api/ha/check", bytes.NewReader(checkReq))
	reqActive.Header.Set(ha.HeaderTimestamp, ts)
	reqActive.Header.Set(ha.HeaderSignature, sig)
	w = httptest.NewRecorder()
	activeH.ServeHTTP(w, reqActive)
	if w.Code != http.StatusConflict {
		t.Fatalf("check against active node: %d, want 409", w.Code)
	}

	// Verify /api/system exposes snapshot.ha cleanly to logged-in viewer/admin.
	if err := os.WriteFile(passiveRoleFile, []byte("passive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: passiveH}
	if code, data := c.login("admin", "Admin password 1", ""); code != 200 {
		t.Fatalf("login: %d %v", code, data)
	}
	w, body := c.do("GET", "/api/system", "", true)
	if w.Code != 200 {
		t.Fatalf("GET /api/system: %d %v", w.Code, body)
	}
	raw, _ := json.Marshal(body)
	var snapView system.Snapshot
	if err := json.Unmarshal(raw, &snapView); err != nil {
		t.Fatal(err)
	}
	if snapView.HA == nil || snapView.HA.Role != ha.RolePassive || !snapView.HA.InSync || snapView.HA.Users != 1 {
		t.Fatalf("unexpected snapshot.HA: %+v", snapView.HA)
	}

	w, haBody := c.do("GET", "/api/ha", "", true)
	if w.Code != 200 {
		t.Fatalf("GET /api/ha: %d %v", w.Code, haBody)
	}
	rawHA, _ := json.Marshal(haBody)
	var haStatus ha.Status
	if err := json.Unmarshal(rawHA, &haStatus); err != nil {
		t.Fatal(err)
	}
	if !haStatus.Enabled || haStatus.LocalCounts.Users != 1 || haStatus.LocalCounts.Admins != 1 || !haStatus.HasSecret {
		t.Fatalf("unexpected /api/ha status: %+v", haStatus)
	}

	// Triggering sync-now on Passive returns 409 conflict.
	w, _ = c.do("POST", "/api/ha/sync-now", `{}`, true)
	if w.Code != http.StatusConflict {
		t.Fatalf("POST /api/ha/sync-now on passive: %d, want 409", w.Code)
	}

	// Mutating configuration/accounts directly on a Passive Standby node must be rejected (409 passive_node).
	w, _ = c.do("POST", "/api/admins", `{"username":"rogue","full_name":"Rogue","role":"admin","disabled":false,"password":"Admin password 2"}`, true)
	if w.Code != http.StatusConflict {
		t.Fatalf("POST /api/admins on passive: %d, want 409", w.Code)
	}
	w, _ = c.do("POST", "/api/users", `{"username":"rogueuser","full_name":"Rogue","password":"User password 2","disabled":false}`, true)
	if w.Code != http.StatusConflict {
		t.Fatalf("POST /api/users on passive: %d, want 409", w.Code)
	}

	// Admin can update node-local HA settings via PUT /api/ha, including VIP-only Web UI enforcement.
	w, putBody := c.do("PUT", "/api/ha", `{"enabled":true,"peer_url":"https://192.168.100.108:8443","mode":"auto","interval_seconds":7,"vip_host":"192.168.100.250","vip_only":true}`, true)
	if w.Code != 200 {
		t.Fatalf("PUT /api/ha: %d %v", w.Code, putBody)
	}
	rawPut, _ := json.Marshal(putBody)
	var updated ha.Status
	if err := json.Unmarshal(rawPut, &updated); err != nil {
		t.Fatal(err)
	}
	if !updated.Enabled || updated.PeerURL != "https://192.168.100.108:8443" || updated.IntervalSeconds != 7 || updated.Source != "ui" || updated.VIPHost != "192.168.100.250" || !updated.VIPOnly {
		t.Fatalf("unexpected updated HA status: %+v", updated)
	}

	// Verify VIP auto-redirect only fires while VIP is alive, never affects /healthz or /api/ha/check,
	// and automatically falls back to direct node access when VIP goes down (HA broken).
	passive.SetVIPAliveForTest(true)
	reqBrowser := httptest.NewRequest(http.MethodGet, "/login?next=/system", nil)
	reqBrowser.Host = "192.168.100.110:8443"
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, reqBrowser)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "http://192.168.100.250:8443/login?next=/system" {
		t.Fatalf("expected 302 redirect to VIP from node IP, got %d location=%q", w.Code, w.Header().Get("Location"))
	}

	reqAPILogin := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader([]byte(`{}`)))
	reqAPILogin.Host = "192.168.100.110:8443"
	reqAPILogin.Header.Set("Content-Type", "application/json")
	reqAPILogin.Header.Set("X-Requested-With", "authway")
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, reqAPILogin)
	if w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte(`"use_vip"`)) {
		t.Fatalf("expected 409 use_vip on direct node /api/login, got %d %s", w.Code, w.Body.String())
	}

	// VIP host itself and /healthz pass through without redirect.
	reqVIP := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqVIP.Host = "192.168.100.250:8443"
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, reqVIP)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on VIP host, got %d", w.Code)
	}
	reqHealthz := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqHealthz.Host = "192.168.100.110:8443"
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, reqHealthz)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz even during VIP-only mode, got %d", w.Code)
	}

	// When VIP breaks / becomes unreachable, physical node IP stops redirecting so admin isn't locked out.
	passive.SetVIPAliveForTest(false)
	w = httptest.NewRecorder()
	passiveH.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://192.168.100.110:8443/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected direct node access (200) once VIP is unreachable, got %d", w.Code)
	}
}

func TestHAPairTwoStandaloneNodesOverHTTP(t *testing.T) {
	secretsKey := bytes.Repeat([]byte{5}, store.SecretsKeySize)
	now := time.Unix(1700000500, 0).UTC()

	newStandalone := func(role string) (*core.Service, http.Handler) {
		dir := t.TempDir()
		db, err := store.Open(filepath.Join(dir, "authway.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if _, err := db.UseSecretsKey(secretsKey); err != nil {
			t.Fatal(err)
		}
		roleFile := filepath.Join(dir, "ha-role")
		if err := os.WriteFile(roleFile, []byte(role+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ring := system.NewLogRing()
		log := slog.New(ring.Handler(slog.NewTextHandler(io.Discard, nil)))
		service, err := core.New(db, network.NewFake(), core.Options{
			PublicHost: "vpn.example.com",
			Log:        log,
			System:     system.New(system.Options{Probe: system.Simulated(), Version: "0.5.0", Log: ring, Now: func() time.Time { return now }}),
			Now:        func() time.Time { return now },
			HA: &core.HAConfig{
				ConfigFile:   filepath.Join(dir, "ha-config.json"),
				RoleFile:     roleFile,
				Mode:         ha.RoleAuto,
				HTTPClient:   &http.Client{},
				VIPProbeFunc: func(context.Context, string) bool { return false },
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.EnsureAdmin("admin", "Admin password 1"); err != nil {
			t.Fatal(err)
		}
		return service, New(service, Options{Log: log}).Handler()
	}

	_, node1H := newStandalone(ha.RoleActive)
	node2, node2H := newStandalone(ha.RolePassive)

	srv1 := httptest.NewServer(node1H)
	defer srv1.Close()
	srv2 := httptest.NewServer(node2H)
	defer srv2.Close()

	c1 := &client{t: t, h: node1H}
	if code, data := c1.login("admin", "Admin password 1", ""); code != 200 {
		t.Fatalf("login node1: %d %v", code, data)
	}

	// Wrong peer password must fail with 400 validation error and leave both nodes unpaired.
	pairBad, _ := json.Marshal(ha.PairPeerInput{
		ConfigInput: ha.ConfigInput{
			Enabled: true, SelfURL: srv1.URL, PeerURL: srv2.URL,
			Secret: "pair-secret-at-least-32-chars!!", Mode: ha.RoleAuto, IntervalSeconds: 5,
		},
		PeerUsername: "admin",
		PeerPassword: "WrongPassword123",
	})
	w, _ := c1.do("POST", "/api/ha/pair", string(pairBad), true)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong peer password, got %d %s", w.Code, w.Body.String())
	}

	// Correct credentials pair both nodes in one step and replicate immediately.
	pairOK, _ := json.Marshal(ha.PairPeerInput{
		ConfigInput: ha.ConfigInput{
			Enabled: true, SelfURL: srv1.URL, PeerURL: srv2.URL,
			Secret: "pair-secret-at-least-32-chars!!", Mode: ha.RoleAuto, IntervalSeconds: 5,
			VIPHost: "192.0.2.250", VIPOnly: true,
		},
		PeerUsername: "admin",
		PeerPassword: "Admin password 1",
	})
	w, body := c1.do("POST", "/api/ha/pair", string(pairOK), true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/ha/pair failed: %d %v", w.Code, body)
	}
	raw, _ := json.Marshal(body)
	var st1 ha.Status
	_ = json.Unmarshal(raw, &st1)
	if !st1.Enabled || !st1.InSync || st1.SelfURL != srv1.URL || st1.PeerURL != srv2.URL {
		t.Fatalf("unexpected paired node1 status: %+v", st1)
	}
	st2 := node2.HAStatus()
	if !st2.Enabled || !st2.InSync || st2.SelfURL != srv2.URL || st2.PeerURL != srv1.URL {
		t.Fatalf("unexpected paired node2 status: %+v", st2)
	}

	// Disable via node1, then re-enable via node1 without re-entering peer password -> /api/ha/enable brings node2 back.
	w, _ = c1.do("PUT", "/api/ha", `{"enabled":false,"peer_url":"`+srv2.URL+`"}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("disable HA failed: %d", w.Code)
	}
	if node2.HAEnabled() {
		t.Fatal("expected node2 disabled after cluster disable")
	}
	w, body = c1.do("PUT", "/api/ha", `{"enabled":true,"self_url":"`+srv1.URL+`","peer_url":"`+srv2.URL+`","mode":"auto","interval_seconds":5,"vip_host":"192.0.2.250","vip_only":true}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable HA failed: %d %v", w.Code, body)
	}
	if !node2.HAEnabled() {
		t.Fatal("expected node2 auto-re-enabled via /api/ha/enable")
	}
}

func TestAdminSessionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "authway.db")
	startAdmin := func() http.Handler {
		db, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		ring := system.NewLogRing()
		log := slog.New(ring.Handler(slog.NewTextHandler(io.Discard, nil)))
		svc, err := core.New(db, network.NewFake(), core.Options{
			PublicHost: "vpn.example.com",
			Log:        log,
			System:     system.New(system.Options{Probe: system.Simulated(), Version: "0.5.0", Log: ring}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.EnsureAdmin("admin", "Admin password 1"); err != nil {
			t.Fatal(err)
		}
		return New(svc, Options{Log: log}).Handler()
	}

	c1 := &client{t: t, h: startAdmin()}
	if code, data := c1.login("admin", "Admin password 1", ""); code != 200 {
		t.Fatalf("login failed: %d %v", code, data)
	}
	// Simulate container restart by starting a fresh Admin + core.Service against the same SQLite database.
	c2 := &client{t: t, h: startAdmin(), cookie: c1.cookie}
	w, body := c2.do("GET", "/api/me", "", true)
	if w.Code != http.StatusOK {
		t.Fatalf("expected persisted session to survive restart, got %d %v", w.Code, body)
	}

	// Logout must remove the persisted session so it does not survive restart afterwards.
	w, _ = c2.do("POST", "/api/logout", "{}", true)
	if w.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", w.Code)
	}
	c3 := &client{t: t, h: startAdmin(), cookie: c1.cookie}
	w, _ = c3.do("GET", "/api/me", "", true)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected logged-out session to stay invalid after restart, got %d", w.Code)
	}
}
