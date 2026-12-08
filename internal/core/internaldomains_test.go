package core

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/phatdo1819/authway-server/internal/store"
)

// With internal domains in the settings, only the names under them open addresses inside the networks of a server:
// whoever controls the DNS of another name of a rule can't point it at one. The other names still reach the internet.
// Without them, every name does, as before. A change closes what names outside them opened.
func TestInternalDomains(t *testing.T) {
	f := setup(t)
	by := Actor{ID: f.admin(), Username: "admin"}
	f.s.opts.StandIns = netip.MustParsePrefix(DefaultStandIns)
	addr := netip.MustParseAddr
	office := f.server(store.AuthKey)
	input := inputOf(office)
	input.Networks = []string{"192.168.1.0/24"}
	input.DNS = []string{"192.168.1.1"}
	if _, err := f.s.UpdateServer(testActor, office.ID, input); err != nil {
		t.Fatal(err)
	}
	peer, err := f.s.CreatePeer(testActor, office.ID, PeerInput{Name: "contractor", Enabled: true,
		Access: access("*.partner.com", "*.corp.lan")})
	if err != nil {
		t.Fatal(err)
	}
	address := addr(peer.Address)
	// a name of the partner that points at an address of the networks: open, while no internal domains are set
	pointed := answer(t, "x.partner.com.", "A 192.168.1.5 300")
	f.s.learn(address, pointed)
	if !f.net.Reaches("wg0", address, addr("192.168.1.5")) {
		t.Fatal("without internal domains: not open")
	}
	f.s.mu.Lock()
	state := f.s.namesStateLocked([]store.Server{{Enabled: true, Networks: []string{"192.168.1.0/24"}, ID: office.ID}})
	f.s.mu.Unlock()
	if state == nil || state.Peers != 1 || len(state.InternalDomains) != 0 {
		t.Errorf("state of the System page: %+v", state)
	}

	// the settings: written as admins do, read one way
	settings, err := f.s.SetSettings(by, SettingsInput{InternalDomains: &[]string{" *.Corp.LAN. ", ".corp.lan", "", "corp.example.com"}})
	if err != nil || !slices.Equal(settings.InternalDomains, []string{"corp.lan", "corp.example.com"}) {
		t.Fatalf("settings: %+v %v", settings.InternalDomains, err)
	}
	if event := f.lastEvent("settings_changed"); event.Detail != "internal domains: corp.lan, corp.example.com" {
		t.Errorf("event: %+v", event)
	}
	// what the partner's name opened closes, the connections too
	if f.net.Reaches("wg0", address, addr("192.168.1.5")) || len(f.net.ForgottenTo) != 1 ||
		f.net.ForgottenTo[0].Address != addr("192.168.1.5") {
		t.Errorf("after the change: learned %+v, closed %+v", f.net.Learned, f.net.ForgottenTo)
	}
	// and opens no longer: the address stays in the answer, closed
	if records := replyRecords(t, f.s.learn(address, pointed)); !slices.Equal(records, []string{"A 192.168.1.5"}) ||
		f.net.Reaches("wg0", address, addr("192.168.1.5")) {
		t.Errorf("the partner's name: %v", records)
	}
	// an internal name does; an alias of it too, the own DNS answers for it
	f.s.learn(address, answer(t, "files.corp.lan.", "CNAME files.corp.lan. nas.storage.local.", "A 192.168.1.20 300 nas.storage.local."))
	if !f.net.Reaches("wg0", address, addr("192.168.1.20")) {
		t.Error("an internal name: not open")
	}
	// the partner's names still reach the internet, through their stand-in addresses
	if records := replyRecords(t, f.s.learn(address, answer(t, "app.partner.com.", "A 203.0.113.10 300"))); len(records) != 1 ||
		!strings.HasPrefix(records[0], "A 198.18.") {
		t.Errorf("an internet address: %v", records)
	}
	f.s.mu.Lock()
	content, err := f.s.backupContentLocked(f.clock.now)
	f.s.mu.Unlock()
	if err != nil || !slices.Equal(content.Settings.InternalDomains, []string{"corp.lan", "corp.example.com"}) {
		t.Errorf("backup: %+v %v", content.Settings.InternalDomains, err)
	}

	// what isn't a domain, and too many
	if _, err := f.s.SetSettings(by, SettingsInput{InternalDomains: &[]string{"corp lan"}}); fields(t, err)["internal_domains"] != "invalid" {
		t.Errorf("not a domain: %v", err)
	}
	var many []string
	for index := range MaxInternalDomains + 1 {
		many = append(many, "site"+strings.Repeat("x", index)+".lan")
	}
	if _, err := f.s.SetSettings(by, SettingsInput{InternalDomains: &many}); fields(t, err)["internal_domains"] != "too_many" {
		t.Errorf("too many: %v", err)
	}
	// none again: every name opens the networks
	if settings, err := f.s.SetSettings(by, SettingsInput{InternalDomains: &[]string{}}); err != nil || len(settings.InternalDomains) != 0 {
		t.Fatalf("none: %+v %v", settings, err)
	}
	if event := f.lastEvent("settings_changed"); event.Detail != "no internal domains" {
		t.Errorf("event: %+v", event)
	}
	f.s.learn(address, pointed)
	if !f.net.Reaches("wg0", address, addr("192.168.1.5")) {
		t.Error("without internal domains again: not open")
	}
}
