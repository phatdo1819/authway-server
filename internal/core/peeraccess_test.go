package core

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
)

// The access rules of a peer can be addresses of other peers too, inside the VPN networks: where the server lets its
// peers reach others, a peer with rules starts connections only to the peers they list. They're not routes of its
// file (the VPN networks are), and the networks of the server don't depend on them.
func TestAccessRulesToPeers(t *testing.T) {
	f := setup(t)
	office := f.server(store.AuthKey)
	other := f.server(store.AuthKey)
	input := inputOf(office)
	input.ClientToClient = true
	if _, err := f.s.UpdateServer(testActor, office.ID, input); err != nil {
		t.Fatal(err)
	}
	staff, err := f.s.CreatePeer(testActor, office.ID, PeerInput{Name: "staff", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// outside the networks and the VPN networks: refused, as before
	if _, err := f.s.CreatePeer(testActor, office.ID, PeerInput{Name: "contractor", Enabled: true,
		Access: access("192.168.1.10", "10.99.0.5")}); fields(t, err)["access"] != "outside" {
		t.Fatalf("outside: %v", err)
	}
	rules := access("192.168.1.10", staff.Address+" tcp/22", other.Network)
	contractor, err := f.s.CreatePeer(testActor, office.ID, PeerInput{Name: "contractor", Enabled: true, Access: rules})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.168.1.10/32", staff.Address + "/32 tcp/22", other.Network}; !slices.Equal(contractor.Access, want) {
		t.Errorf("rules kept: %v", contractor.Access)
	}
	var got network.Peer
	for _, server := range f.net.State.Servers {
		for _, peer := range server.Peers {
			if peer.Address.String() == contractor.Address {
				got = peer
			}
		}
	}
	tcp22, _ := network.ParsePorts([]string{"tcp/22"})
	if !slices.Equal(got.Access, []netip.Prefix{netip.MustParsePrefix("192.168.1.10/32")}) || len(got.ToPeers) != 2 ||
		got.ToPeers[0].Prefix != netip.MustParsePrefix(staff.Address+"/32") || got.ToPeers[0].Ports.String() != tcp22.String() ||
		got.ToPeers[1].Prefix != netip.MustParsePrefix(other.Network) || !got.ToPeers[1].Ports.All() {
		t.Errorf("the firewall gets: %+v", got)
	}
	// its file routes the VPN network anyway, and only the rules inside the networks besides
	_, text, err := f.s.PeerConfig(testActor, contractor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !containsLine(text, "AllowedIPs = "+office.Network+", "+office.Network6+", 192.168.1.10/32") {
		t.Errorf("file:\n%s", text)
	}
	// the networks of the server change without them
	input.Networks = []string{"192.168.1.0/24", "192.168.2.0/24"}
	if _, err := f.s.UpdateServer(testActor, office.ID, input); err != nil {
		t.Errorf("the networks with rules to peers: %v", err)
	}
}

func containsLine(text, line string) bool {
	return slices.Contains(splitLines(text), line)
}

func splitLines(text string) []string {
	var lines []string
	start := 0
	for index := range len(text) {
		if text[index] == '\n' {
			lines = append(lines, text[start:index])
			start = index + 1
		}
	}
	return append(lines, text[start:])
}
