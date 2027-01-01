package core

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
)

func TestHAUpgradeValidationAndStatusTransitions(t *testing.T) {
	if got, err := ha.NormalizeUpgradeTag("v0.5.1"); err != nil || got != "0.5.1" {
		t.Fatalf("expected v0.5.1 -> 0.5.1, got %q (%v)", got, err)
	}
	if got, err := ha.NormalizeUpgradeTag("latest"); err != nil || got != "latest" {
		t.Fatalf("expected latest, got %q (%v)", got, err)
	}
	if _, err := ha.NormalizeUpgradeTag("bad;tag"); err == nil {
		t.Fatal("expected shell metacharacters in upgrade tag to be rejected")
	}
	if cmp, ok := ha.CompareSemver("0.5.0+ha", "0.5.1"); !ok || cmp >= 0 {
		t.Fatalf("expected 0.5.0+ha < 0.5.1, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := ha.CompareSemver("0.5.1-rc1", "0.5.1"); !ok || cmp >= 0 {
		t.Fatalf("expected prerelease 0.5.1-rc1 < 0.5.1, got cmp=%d ok=%v", cmp, ok)
	}

	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "standalone.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	clk := &clock{now: time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)}
	svc, err := New(db, network.NewFake(), Options{
		LoginPort: 8181,
		Now:       clk.Now,
		Version:   "0.5.0+ha",
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		HA: &HAConfig{
			RoleFile:   filepath.Join(dir, "ha-role"),
			ConfigFile: filepath.Join(dir, "ha-config.json"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Before install-ha.sh --updater-only, StartHAUpgrade refuses safely.
	if _, err := svc.StartHAUpgrade(context.Background(), testActor, ha.UpgradeInput{Tag: "0.5.1"}); err == nil {
		t.Fatal("expected StartHAUpgrade to fail when upgrade-agent.json is missing")
	}

	// Mark host updater installed and verify standalone upgrade queueing.
	agentRaw, _ := json.Marshal(hostUpgradeAgentInfo{Installed: true, Repo: "ghcr.io/phatdo1819/authway-server", UpdatedAt: clk.Now().Unix()})
	if err := os.WriteFile(filepath.Join(dir, haUpgradeAgentFile), agentRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := svc.StartHAUpgrade(context.Background(), testActor, ha.UpgradeInput{Tag: "v0.5.1"})
	if err != nil {
		t.Fatalf("StartHAUpgrade standalone: %v", err)
	}
	if st.Phase != "upgrading_local" || st.Tag != "0.5.1" {
		t.Fatalf("unexpected standalone upgrade status: %+v", st)
	}
	reqRaw, err := os.ReadFile(filepath.Join(dir, haUpgradeRequestFile))
	if err != nil {
		t.Fatalf("expected upgrade-request.json written: %v", err)
	}
	var req hostUpgradeRequest
	if err := json.Unmarshal(reqRaw, &req); err != nil || req.FailoverFirst || req.Tag != "0.5.1" || req.ID != st.ID {
		t.Fatalf("unexpected upgrade-request.json: %+v (%v)", req, err)
	}
}

func TestHAUpgradePromotedActiveWaitsForFormerPrimary(t *testing.T) {
	dir := t.TempDir()
	role := filepath.Join(dir, "role")
	if err := os.WriteFile(role, []byte("active\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "node.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	clk := &clock{now: time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)}
	peerClient := &http.Client{Transport: failingTransport{}}
	svc, err := New(db, network.NewFake(), Options{
		LoginPort: 8181,
		Now:       clk.Now,
		Version:   "0.5.1",
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		HA: &HAConfig{
			PeerURL:    "https://192.168.100.108:8443",
			Secret:     "shared-ha-test-secret-0123456789",
			Mode:       ha.RoleAuto,
			RoleFile:   role,
			ConfigFile: filepath.Join(dir, "ha-config.json"),
			HTTPClient: peerClient,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := clk.Now().Unix()
	agentRaw, _ := json.Marshal(hostUpgradeAgentInfo{Installed: true, Repo: "ghcr.io/phatdo1819/authway-server", UpdatedAt: now})
	if err := os.WriteFile(filepath.Join(dir, haUpgradeAgentFile), agentRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	localStatus, _ := json.Marshal(ha.NodeUpgradeStatus{
		ID:        "upg-test1234",
		Phase:     "completed",
		Tag:       "0.5.1",
		UpdatedAt: now,
		Message:   "Upgraded to 0.5.1",
	})
	if err := os.WriteFile(filepath.Join(dir, haUpgradeStatusFile), localStatus, 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: Promoted Active hasn't heard back from restarting former Primary yet -> upgrading_active, NOT completed.
	st := svc.HAUpgradeStatus()
	if st.Phase != "upgrading_active" {
		t.Fatalf("expected upgrading_active right after failover when Peer is nil, got %+v", st)
	}

	// Case 2: Former Primary replies while still restarting/verifying with matching ID -> upgrading_active.
	m := svc.currentHA()
	m.mu.Lock()
	m.lastPeer = &ha.PeerSummary{
		Reachable: true,
		Role:      ha.RolePassive,
		Upgrade: &ha.NodeUpgradeStatus{
			ID:        "upg-test1234",
			Phase:     "verifying",
			Tag:       "0.5.1",
			UpdatedAt: now + 5,
			Message:   "Waiting for authway-server healthcheck...",
		},
	}
	m.mu.Unlock()
	st = svc.HAUpgradeStatus()
	if st.Phase != "upgrading_active" {
		t.Fatalf("expected upgrading_active while former Primary is verifying, got %+v", st)
	}

	// Case 3: Former Primary reports completed with matching ID -> completed.
	m.mu.Lock()
	m.lastPeer.Upgrade.Phase = "completed"
	m.lastPeer.Upgrade.UpdatedAt = now + 10
	m.mu.Unlock()
	st = svc.HAUpgradeStatus()
	if st.Phase != "completed" {
		t.Fatalf("expected completed once both nodes completed upg-test1234, got %+v", st)
	}
}
