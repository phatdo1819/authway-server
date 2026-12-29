package network

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRuleset(t *testing.T) {
	state := State{
		LoginPort: 8181, RedirectPort: 8180, DNSPort: 8153,
		Servers: []Server{
			{
				Interface: "wg0",
				Address:   netip.MustParsePrefix("10.8.0.1/24"),
				Gated:     true,
				Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("172.16.0.0/16")},
				Peers: []Peer{
					{Address: netip.MustParseAddr("10.8.0.2")},
					{Address: netip.MustParseAddr("10.8.0.3"), RouteAll: true},
				},
				Sessions: []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("10.8.0.2")},
			},
			{Interface: "wg1", Address: netip.MustParsePrefix("10.8.1.1/24")},
		},
	}
	rules := Ruleset(state)
	for _, want := range []string{
		"table inet authway\ndelete table inet authway\ntable inet authway {\n",
		"set wg0_sessions {\n\t\ttype ipv4_addr\n\t\telements = { 10.8.0.2 }\n\t}",
		"set wg0_route_all {\n\t\ttype ipv4_addr\n\t\telements = { 10.8.0.3 }\n\t}",
		"set wg1_route_all {\n\t\ttype ipv4_addr\n\t}",
		`iifname "wg0" ip daddr 10.8.0.1 tcp dport 8181 accept`,
		`iifname "wg0" ip daddr 10.8.0.1 icmp type echo-request accept`,
		// the ports of the login page are closed to the other interfaces, without any redirect too
		"tcp dport { 8181, 8180 } drop",
		"udp dport 8153 drop",
		`iifname "wg0" ip saddr != @wg0_sessions meta l4proto tcp reject with tcp reset`,
		`iifname "wg0" ip saddr != @wg0_sessions reject with icmpx type admin-prohibited`,
		`oifname "wg0" ip daddr != @wg0_sessions drop`,
		"ip daddr { 192.168.1.0/24, 172.16.0.0/16 } accept",
		`ip saddr 10.8.0.0/24 oifname != "wg*" masquerade`,
		`ip saddr 10.8.1.0/24 oifname != "wg*" masquerade`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in:\n%s", want, rules)
		}
	}
	// the server without login has no gate
	if strings.Contains(rules, "wg1_sessions") {
		t.Error("wg1 has a gate")
	}
	// without Redirect, no redirect
	if strings.Contains(rules, "prerouting") || strings.Contains(rules, "redirect to") ||
		strings.Contains(rules, `"wg0" ip daddr 10.8.0.1 udp dport 8153`) {
		t.Error("redirects without Redirect")
	}
	// the gate and the rules of each server come before the established connections: a logout, fewer networks or a
	// peer that no longer sends all its traffic cut the connections already open
	forward := strings.Index(rules, "chain forward {")
	established := forward + strings.Index(rules[forward:], "ct state established,related accept")
	for _, before := range []string{
		`iifname "wg0" ip saddr != @wg0_sessions meta l4proto tcp reject`,
		`iifname "wg0" jump wg0_forward`,
		`iifname "wg1" jump wg1_forward`,
	} {
		if at := strings.Index(rules, before); at < forward || at > established {
			t.Errorf("%q must come before the established connections in forward:\n%s", before, rules)
		}
	}
	// each chain of a server ends with a verdict: no packet of a peer goes back to the established connections
	for _, chain := range []string{"chain wg0_forward {", "chain wg1_forward {"} {
		start := strings.Index(rules, chain)
		end := start + strings.Index(rules[start:], "\n\t}")
		if !strings.HasSuffix(rules[start:end], "\t\tdrop") {
			t.Errorf("%s doesn't end with drop:\n%s", chain, rules[start:end])
		}
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Error("unbalanced braces")
	}
}

func TestRedirect(t *testing.T) {
	state := State{
		LoginPort: 8181, RedirectPort: 8180, DNSPort: 8153,
		Servers: []Server{
			{Interface: "wg0", Address: netip.MustParsePrefix("10.8.0.1/24"), Gated: true, Redirect: true},
			// a server without login has nothing to redirect to
			{Interface: "wg1", Address: netip.MustParsePrefix("10.8.1.1/24"), Redirect: true},
		},
	}
	rules := Ruleset(state)
	for _, want := range []string{
		"type nat hook prerouting priority dstnat; policy accept;",
		`iifname "wg0" ip saddr != @wg0_sessions udp dport 53 meter wg0_dns_limit { ip saddr limit rate 20/second } redirect to :8153`,
		`iifname "wg0" ip saddr != @wg0_sessions tcp dport 80 redirect to :8180`,
		`iifname "wg0" ip daddr 10.8.0.1 tcp dport 8180 accept`,
		`iifname "wg0" ip daddr 10.8.0.1 udp dport 8153 accept`,
		"tcp dport { 8181, 8180 } drop",
		"udp dport 8153 drop",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, `iifname "wg1" ip saddr`) || strings.Contains(rules, `"wg1" ip daddr 10.8.1.1 udp dport 8153`) {
		t.Errorf("wg1 has a gate or a redirect:\n%s", rules)
	}
}

func TestPeerTraffic(t *testing.T) {
	state := State{
		LoginPort: 8181,
		Servers: []Server{
			// wg9 isn't applied: disabled, or deleted
			{Interface: "wg0", Address: netip.MustParsePrefix("10.8.0.1/24"), Gated: true, ClientToClient: true, Reaches: []string{"wg1", "wg9"}},
			{Interface: "wg1", Address: netip.MustParsePrefix("10.8.1.1/24")},
			{Interface: "wg2", Address: netip.MustParsePrefix("10.8.2.1/24")},
		},
	}
	rules := Ruleset(state)
	chain := func(name string) string {
		start := strings.Index(rules, "chain "+name+" {")
		if start < 0 {
			t.Fatalf("no chain %s:\n%s", name, rules)
		}
		end := strings.Index(rules[start:], "\n\t}")
		return rules[start : start+end]
	}
	// before the drop of the other tunnels
	order := func(text string, lines ...string) {
		t.Helper()
		at := -1
		for _, line := range lines {
			index := strings.Index(text, line)
			if index < 0 || index < at {
				t.Fatalf("%q missing or out of order in:\n%s", line, text)
			}
			at = index
		}
	}
	order(chain("wg0_forward"), `oifname "wg0" accept`, `oifname "wg1" accept`, `oifname "wg*" drop`)
	// the answers of wg1, never its new connections
	order(chain("wg1_forward"), `oifname "wg0" ct state established,related accept`, `oifname "wg*" drop`)
	for _, unwanted := range []string{`oifname "wg9"`, `oifname "wg1" accept`, `oifname "wg2"`} {
		if strings.Contains(chain("wg1_forward"), unwanted) || strings.Contains(chain("wg2_forward"), unwanted) {
			t.Errorf("%s in:\n%s", unwanted, rules)
		}
	}
	if strings.Contains(rules, `oifname "wg9"`) {
		t.Errorf("a server not applied is reached:\n%s", rules)
	}
	// the gate of wg0 comes first: both peers must be logged in
	order(rules, `oifname "wg0" ip daddr != @wg0_sessions drop`, `iifname "wg0" jump wg0_forward`, "chain wg0_forward")
}

// A peer with access rules starts connections to other peers only as its rules allow: the addresses of peers in its
// rules, with their ports, then the traffic between peers of its server decides as for any peer. Its answers to the
// connections of the others aren't checked. Without traffic between peers, nothing changes.
func TestAccessRulesToPeers(t *testing.T) {
	limited := Peer{Address: netip.MustParseAddr("10.8.0.2"), Address6: netip.MustParseAddr("fd00:1::2"),
		Access: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/32")},
		ToPeers: []PortAccess{
			{Prefix: netip.MustParsePrefix("10.8.0.5/32")},
			{Prefix: netip.MustParsePrefix("10.8.1.0/24"), Ports: Ports{TCP: []PortRange{{From: 22, To: 22}}}},
			{Prefix: netip.MustParsePrefix("fd00:1::5/128")},
		}}
	// rules, but none to peers
	closed := Peer{Address: netip.MustParseAddr("10.8.0.3"), Address6: netip.MustParseAddr("fd00:1::3"),
		Access: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	open := Peer{Address: netip.MustParseAddr("10.8.0.4"), Address6: netip.MustParseAddr("fd00:1::4")}
	state := State{LoginPort: 8181, Servers: []Server{
		{Interface: "wg0", Address: netip.MustParsePrefix("10.8.0.1/24"), Address6: netip.MustParsePrefix("fd00:1::1/64"),
			Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, ClientToClient: true, Reaches: []string{"wg1"},
			Peers: []Peer{limited, closed, open}},
		{Interface: "wg1", Address: netip.MustParsePrefix("10.8.1.1/24")},
	}}
	rules := Ruleset(state)
	chain := func(name string) string {
		start := strings.Index(rules, "chain "+name+" {")
		if start < 0 {
			t.Fatalf("no chain %s:\n%s", name, rules)
		}
		end := strings.Index(rules[start:], "\n\t}")
		return rules[start : start+end]
	}
	forward := chain("wg0_forward")
	jump := `oifname "wg*" ct direction original ip saddr { 10.8.0.2, 10.8.0.3 } jump wg0_peers`
	jump6 := `oifname "wg*" ct direction original ip6 saddr { fd00:1::2, fd00:1::3 } jump wg0_peers`
	for _, line := range []string{jump, jump6} {
		at, accept := strings.Index(forward, line), strings.Index(forward, `oifname "wg0" accept`)
		if at < 0 || accept < 0 || at > accept {
			t.Errorf("%q not before the traffic between peers in:\n%s", line, forward)
		}
	}
	want := strings.Join([]string{
		"chain wg0_peers {",
		"\t\tip saddr 10.8.0.2 ip daddr 10.8.1.0/24 tcp dport 22 return",
		"\t\tip saddr 10.8.0.2 ip daddr { 10.8.0.5/32 } return",
		"\t\tip6 saddr fd00:1::2 ip6 daddr { fd00:1::5/128 } return",
		"\t\tdrop",
	}, "\n")
	if got := chain("wg0_peers"); got != want {
		t.Errorf("chain:\n%s\nwant:\n%s", got, want)
	}
	// a packet the connection tracking can't place has no direction, so it would skip the jump: dropped first
	top := "chain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state invalid drop\n"
	if forward := chain("forward"); !strings.HasPrefix(forward, top) {
		t.Errorf("forward:\n%s", forward)
	}
	// no traffic between peers: the tunnels are dropped anyway
	state.Servers[0].ClientToClient, state.Servers[0].Reaches = false, nil
	if rules := Ruleset(state); strings.Contains(rules, "wg0_peers") {
		t.Errorf("without traffic between peers:\n%s", rules)
	}
}

// a routed server keeps the addresses of its peers towards its networks, and the internet of its peers still goes
// out translated; with Inbound its networks start connections to its peers, logged in, and nothing else does
func TestRouted(t *testing.T) {
	state := State{
		LoginPort: 8181,
		Servers: []Server{
			{
				Interface: "wg0", Gated: true, Routed: true, Inbound: true,
				Address:  netip.MustParsePrefix("10.8.0.1/24"),
				Address6: netip.MustParsePrefix("fd00:1:2:3::1/64"),
				Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("2001:db8:5::/64")},
			},
			{Interface: "wg1", Routed: true, Address: netip.MustParsePrefix("10.8.1.1/24"),
				Networks: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/16")}},
			// translated: its network sees the container, and starts nothing to its peers
			{Interface: "wg2", Address: netip.MustParsePrefix("10.8.2.1/24"),
				Networks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}},
		},
	}
	rules := Ruleset(state)
	for _, want := range []string{
		`ip saddr 10.8.0.0/24 oifname != "wg*" ip daddr != { 192.168.1.0/24 } masquerade`,
		`ip6 saddr fd00:1:2:3::/64 oifname != "wg*" ip6 daddr != { 2001:db8:5::/64 } masquerade`,
		`ip saddr 10.8.1.0/24 oifname != "wg*" ip daddr != { 172.16.0.0/16 } masquerade`,
		`ip saddr 10.8.2.0/24 oifname != "wg*" masquerade`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in:\n%s", want, rules)
		}
	}
	start := strings.Index(rules, "chain forward {")
	forward := rules[start : start+strings.Index(rules[start:], "\n\t}")]
	order := func(lines ...string) {
		t.Helper()
		at := -1
		for _, line := range lines {
			index := strings.Index(forward, line)
			if index < 0 || index < at {
				t.Fatalf("%q missing or out of order in:\n%s", line, forward)
			}
			at = index
		}
	}
	// the gate first: only the peers logged in; the jumps of the peers before, their packets never come here
	order(`oifname "wg0" ip daddr != @wg0_sessions drop`, `oifname "wg0" ip6 daddr != @wg0_sessions6 drop`,
		`iifname "wg2" jump wg2_forward`,
		`iifname != "wg*" oifname "wg0" ct direction original ip saddr { 192.168.1.0/24 } accept`,
		`iifname != "wg*" oifname "wg0" ct direction original ip6 saddr { 2001:db8:5::/64 } accept`,
		`oifname "wg0" ct direction original drop`,
		`oifname "wg1" ct direction original drop`,
		`oifname "wg2" ct direction original drop`,
		"ct state established,related accept")
	if strings.Count(forward, "ct direction original ip") != 2 {
		t.Errorf("connections from outside to the peers of wg1 or wg2:\n%s", forward)
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Error("unbalanced braces")
	}
}

func TestSessionCommand(t *testing.T) {
	address := netip.MustParseAddr("10.8.0.2")
	if got := SessionCommand(true, "wg0", address); got != "add element inet authway wg0_sessions { 10.8.0.2 }" {
		t.Error(got)
	}
	if got := SessionCommand(false, "wg0", address); got != "delete element inet authway wg0_sessions { 10.8.0.2 }" {
		t.Error(got)
	}
}

// IPv6 goes through the same gate as IPv4, on the servers with an IPv6 network; the gated servers without one have
// the IPv6 gate too, and every server without one drops IPv6
func TestRulesetIPv6(t *testing.T) {
	state := State{
		LoginPort: 8181, RedirectPort: 8180, DNSPort: 8153,
		Servers: []Server{
			{
				Interface: "wg0", Gated: true, Redirect: true,
				Address:  netip.MustParsePrefix("10.8.0.1/24"),
				Address6: netip.MustParsePrefix("fd00:1:2:3::1/64"),
				Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("2001:db8:5::/64")},
				Peers: []Peer{
					{Address: netip.MustParseAddr("10.8.0.2"), Address6: netip.MustParseAddr("fd00:1:2:3::2")},
					{Address: netip.MustParseAddr("10.8.0.3"), Address6: netip.MustParseAddr("fd00:1:2:3::3"), RouteAll: true},
				},
				Sessions: []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("fd00:1:2:3::2")},
			},
			// gated, without IPv6: an IPv6 network of the networks it reaches isn't used
			{Interface: "wg1", Gated: true, Address: netip.MustParsePrefix("10.8.1.1/24"),
				Networks: []netip.Prefix{netip.MustParsePrefix("2001:db8:6::/64")}},
		},
	}
	rules := Ruleset(state)
	chain := func(name string) string {
		start := strings.Index(rules, "chain "+name+" {")
		if start < 0 {
			t.Fatalf("no chain %s:\n%s", name, rules)
		}
		return rules[start : start+strings.Index(rules[start:], "\n\t}")]
	}
	for _, want := range []string{
		"set wg0_sessions {\n\t\ttype ipv4_addr\n\t\telements = { 10.8.0.2 }\n\t}",
		"set wg0_sessions6 {\n\t\ttype ipv6_addr\n\t\telements = { fd00:1:2:3::2 }\n\t}",
		"set wg0_route_all6 {\n\t\ttype ipv6_addr\n\t\telements = { fd00:1:2:3::3 }\n\t}",
		"set wg1_sessions6 {\n\t\ttype ipv6_addr\n\t}",
		`iifname "wg0" ip6 daddr fd00:1:2:3::1 icmpv6 type echo-request accept`,
		`iifname "wg0" ip6 daddr fd00:1:2:3::1 tcp dport 8181 accept`,
		`iifname "wg0" ip6 daddr fd00:1:2:3::1 tcp dport 8180 accept`,
		`iifname "wg0" ip6 daddr fd00:1:2:3::1 udp dport 8153 accept`,
		`iifname "wg0" ip6 saddr != @wg0_sessions6 udp dport 53 meter wg0_dns_limit6 { ip6 saddr limit rate 20/second } redirect to :8153`,
		`iifname "wg0" ip6 saddr != @wg0_sessions6 tcp dport 80 redirect to :8180`,
		`ip6 saddr fd00:1:2:3::/64 oifname != "wg*" masquerade`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in:\n%s", want, rules)
		}
	}
	// the gate of both versions comes before the rules of the servers and the established connections, on both
	// gated servers
	forward := chain("forward")
	for _, iface := range []string{"wg0", "wg1"} {
		jump := strings.Index(forward, `iifname "`+iface+`" jump`)
		for _, gate := range []string{
			`iifname "` + iface + `" ip6 saddr != @` + iface + `_sessions6 meta l4proto tcp reject with tcp reset`,
			`iifname "` + iface + `" ip6 saddr != @` + iface + `_sessions6 reject with icmpx type admin-prohibited`,
			`oifname "` + iface + `" ip6 daddr != @` + iface + `_sessions6 drop`,
		} {
			if at := strings.Index(forward, gate); at < 0 || at > jump {
				t.Errorf("%q missing or after the jump in:\n%s", gate, forward)
			}
		}
	}
	wg0, wg1 := chain("wg0_forward"), chain("wg1_forward")
	for _, want := range []string{"ip6 saddr @wg0_route_all6 accept", "ip6 daddr { 2001:db8:5::/64 } accept", "ip daddr { 192.168.1.0/24 } accept"} {
		if !strings.Contains(wg0, want) {
			t.Errorf("missing %q in:\n%s", want, wg0)
		}
	}
	if strings.Contains(wg0, "meta nfproto ipv6 drop") {
		t.Errorf("wg0 drops IPv6:\n%s", wg0)
	}
	if !strings.HasPrefix(strings.TrimSpace(strings.SplitN(wg1, "\n", 2)[1]), "meta nfproto ipv6 drop") || strings.Contains(wg1, "ip6 ") {
		t.Errorf("wg1 doesn't drop IPv6 first:\n%s", wg1)
	}
	// nothing of IPv6 for wg1 but its gate
	for _, unwanted := range []string{"wg1_route_all6", `iifname "wg1" ip6 daddr`, "2001:db8:6::", `ip6 saddr != @wg1_sessions6 udp dport 53`} {
		if strings.Contains(rules, unwanted) {
			t.Errorf("%q in:\n%s", unwanted, rules)
		}
	}
	// the IPv6 and the IPv4 rules don't mix the versions
	if strings.Contains(rules, "ip daddr fd00") || strings.Contains(rules, "ip6 daddr 10.") || strings.Contains(rules, "ip saddr fd00") {
		t.Errorf("versions mixed:\n%s", rules)
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Error("unbalanced braces")
	}
	if got := SessionCommand(true, "wg0", netip.MustParseAddr("fd00:1:2:3::2")); got != "add element inet authway wg0_sessions6 { fd00:1:2:3::2 }" {
		t.Error(got)
	}
}

// A peer with access rules reaches its own networks, the DNS servers of its server, and with RouteAll the internet:
// nothing else of the networks of the server nor of the private networks. On a routed server with Inbound, only its
// own networks start connections to it. The other peers keep the rules of their server.
func TestAccessRules(t *testing.T) {
	state := State{
		LoginPort: 8181,
		Servers: []Server{{
			Interface: "wg0", Routed: true, Inbound: true,
			Address:  netip.MustParsePrefix("10.8.0.1/24"),
			Address6: netip.MustParsePrefix("fd00:1::1/64"),
			Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.20.0.0/16"),
				netip.MustParsePrefix("fd00:5::/64")},
			DNS: []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fd00:5::53")},
			Peers: []Peer{
				{Address: netip.MustParseAddr("10.8.0.2"), Address6: netip.MustParseAddr("fd00:1::2"),
					Access: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/32")}},
				{Address: netip.MustParseAddr("10.8.0.3"), Address6: netip.MustParseAddr("fd00:1::3"), RouteAll: true,
					Access: []netip.Prefix{netip.MustParsePrefix("192.168.1.20/32"), netip.MustParsePrefix("fd00:5::20/128")}},
				{Address: netip.MustParseAddr("10.8.0.4"), Address6: netip.MustParseAddr("fd00:1::4")},
			},
		}},
	}
	rules := Ruleset(state)
	section := func(start string) string {
		at := strings.Index(rules, start)
		if at < 0 {
			t.Fatalf("no %q in:\n%s", start, rules)
		}
		return rules[at : at+strings.Index(rules[at:], "\n\t}")]
	}
	order := func(text string, lines ...string) {
		t.Helper()
		at := -1
		for _, line := range lines {
			index := strings.Index(text, line)
			if index < 0 || index < at {
				t.Fatalf("%q missing or out of order in:\n%s", line, text)
			}
			at = index
		}
	}
	peers := section("chain wg0_forward {")
	order(peers,
		`oifname "wg*" drop`,
		"ip saddr 10.8.0.2 ip daddr { 192.168.1.10/32 } accept",
		"ip saddr 10.8.0.3 ip daddr { 192.168.1.20/32 } accept",
		"ip saddr { 10.8.0.2, 10.8.0.3 } ip daddr { 192.168.1.1, 1.1.1.1 } meta l4proto { tcp, udp } th dport 53 accept",
		"ip saddr { 10.8.0.2, 10.8.0.3 } ip daddr { 192.168.1.0/24, 10.20.0.0/16 } drop",
		"ip saddr { 10.8.0.2, 10.8.0.3 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop",
		"ip6 saddr fd00:1::3 ip6 daddr { fd00:5::20/128 } accept",
		"ip6 saddr { fd00:1::2, fd00:1::3 } ip6 daddr { fd00:5::53 } meta l4proto { tcp, udp } th dport 53 accept",
		"ip6 saddr { fd00:1::2, fd00:1::3 } ip6 daddr { fd00:5::/64 } drop",
		"ip6 saddr { fd00:1::2, fd00:1::3 } ip6 daddr { fc00::/7, fe80::/10 } drop",
		"ip saddr @wg0_route_all accept",
		"ip daddr { 192.168.1.0/24, 10.20.0.0/16 } accept",
		"ip6 daddr { fd00:5::/64 } accept\n\t\tdrop")
	// the first peer has no IPv6 network of its own; the third has no rules
	if strings.Contains(peers, "ip6 saddr fd00:1::2 ip6 daddr") || strings.Contains(rules, "10.8.0.4") ||
		strings.Contains(rules, "fd00:1::4") {
		t.Errorf("rules of a peer without them:\n%s", peers)
	}
	forward := section("chain forward {")
	order(forward,
		`iifname "wg0" jump wg0_forward`,
		`iifname != "wg*" oifname "wg0" ct direction original ip daddr 10.8.0.2 ip saddr { 192.168.1.10/32 } accept`,
		`iifname != "wg*" oifname "wg0" ct direction original ip daddr 10.8.0.3 ip saddr { 192.168.1.20/32 } accept`,
		`oifname "wg0" ct direction original ip daddr { 10.8.0.2, 10.8.0.3 } drop`,
		`iifname != "wg*" oifname "wg0" ct direction original ip6 daddr fd00:1::3 ip6 saddr { fd00:5::20/128 } accept`,
		`oifname "wg0" ct direction original ip6 daddr { fd00:1::2, fd00:1::3 } drop`,
		`iifname != "wg*" oifname "wg0" ct direction original ip saddr { 192.168.1.0/24, 10.20.0.0/16 } accept`,
		`oifname "wg0" ct direction original drop`)
	// NAT and routed alike: the translation doesn't depend on the rules of the peers
	if !strings.Contains(rules, `ip saddr 10.8.0.0/24 oifname != "wg*" ip daddr != { 192.168.1.0/24, 10.20.0.0/16 } masquerade`) {
		t.Errorf("translation:\n%s", rules)
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Error("unbalanced braces")
	}

	// without peers with rules, nothing of them
	state.Servers[0].Peers = state.Servers[0].Peers[2:]
	if rules := Ruleset(state); strings.Contains(rules, "th dport 53") || strings.Contains(rules, "fc00::/7") {
		t.Errorf("rules without peers with access rules:\n%s", rules)
	}
}

// The peers with names in their access rules: their DNS queries go to Authway Server once they're logged in, and they
// reach the addresses learned for them, on new connections; a connection opened then stays open.
func TestNames(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	state := State{
		LoginPort: 8181, RedirectPort: 8180, DNSPort: 8153, ResolverPort: 8154,
		Servers: []Server{{
			Interface: "wg0", Gated: true, Redirect: true, Routed: true, Inbound: true,
			Address: prefix("10.8.0.1/24"), Address6: prefix("fd00:1::1/64"),
			Networks: []netip.Prefix{prefix("192.168.1.0/24"), prefix("fd00:5::/64")},
			Peers: []Peer{
				{Address: addr("10.8.0.2"), Address6: addr("fd00:1::2"), Access: []netip.Prefix{}, Names: true,
					Learned: []netip.Addr{addr("192.168.1.10"), addr("fd00:5::10"), addr("192.168.1.10")}},
				{Address: addr("10.8.0.3"), Address6: addr("fd00:1::3"), Access: []netip.Prefix{prefix("192.168.1.20/32")}},
				{Address: addr("10.8.0.5"), Address6: addr("fd00:1::5"), Access: []netip.Prefix{prefix("192.168.1.30/32")},
					Names: true, Learned: []netip.Addr{addr("192.168.1.11")}},
			},
		}, {
			Interface: "wg1", Address: prefix("10.9.0.1/24"), Networks: []netip.Prefix{prefix("192.168.2.0/24")},
			Peers: []Peer{{Address: addr("10.9.0.2"), Access: []netip.Prefix{}, Names: true}},
		}, {
			Interface: "wg2", Address: prefix("10.10.0.1/24"), Networks: []netip.Prefix{prefix("192.168.3.0/24")},
			Peers: []Peer{{Address: addr("10.10.0.2"), Access: []netip.Prefix{prefix("192.168.3.5/32")}}},
		}},
	}
	rules := Ruleset(state)
	order := func(lines ...string) {
		t.Helper()
		at := -1
		for _, line := range lines {
			index := strings.Index(rules, line)
			if index < 0 || index < at {
				t.Fatalf("%q missing or out of order in:\n%s", line, rules)
			}
			at = index
		}
	}
	order(
		"set wg0_learned {\n\t\ttype ipv4_addr . ipv4_addr\n\t\telements = { 10.8.0.2 . 192.168.1.10, 10.8.0.5 . 192.168.1.11 }\n\t}",
		"set wg0_learned6 {\n\t\ttype ipv6_addr . ipv6_addr\n\t\telements = { fd00:1::2 . fd00:5::10 }\n\t}",
		// a server without IPv6, and nothing learned yet
		"set wg1_learned {\n\t\ttype ipv4_addr . ipv4_addr\n\t}",
		"tcp dport { 8181, 8180, 8154 } drop",
		"udp dport { 8153, 8154 } drop",
		`iifname "wg0" ip saddr { 10.8.0.2, 10.8.0.5 } ip saddr @wg0_sessions ip daddr 10.8.0.1 meta l4proto { tcp, udp } th dport 8154 accept`,
		`iifname "wg0" ip6 saddr { fd00:1::2, fd00:1::5 } ip6 saddr @wg0_sessions6 ip6 daddr fd00:1::1 meta l4proto { tcp, udp } th dport 8154 accept`,
		// without a login: always
		`iifname "wg1" ip saddr { 10.9.0.2 } ip daddr 10.9.0.1 meta l4proto { tcp, udp } th dport 8154 accept`,
		"meta l4proto tcp reject with tcp reset",
		`iifname "wg0" ip saddr != @wg0_sessions udp dport 53 meter wg0_dns_limit { ip saddr limit rate 20/second } redirect to :8153`,
		`iifname "wg0" ip saddr { 10.8.0.2, 10.8.0.5 } ip saddr @wg0_sessions udp dport 53 redirect to :8154`,
		`iifname "wg0" ip saddr { 10.8.0.2, 10.8.0.5 } ip saddr @wg0_sessions tcp dport 53 redirect to :8154`,
		`iifname "wg0" ip6 saddr { fd00:1::2, fd00:1::5 } ip6 saddr @wg0_sessions6 udp dport 53 redirect to :8154`,
		`iifname "wg1" ip saddr { 10.9.0.2 } udp dport 53 redirect to :8154`,
		// the connections from the networks: from the learned addresses too
		`iifname != "wg*" oifname "wg0" ct direction original ip daddr 10.8.0.3 ip saddr { 192.168.1.20/32 } accept`,
		`iifname != "wg*" oifname "wg0" ct direction original ip daddr . ip saddr @wg0_learned accept`,
		`oifname "wg0" ct direction original ip daddr { 10.8.0.2, 10.8.0.3, 10.8.0.5 } drop`,
		`iifname != "wg*" oifname "wg0" ct direction original ip6 daddr . ip6 saddr @wg0_learned6 accept`,
		// the chain of the server: the rules of the addresses, the learned ones, then the drops
		"ip saddr 10.8.0.3 ip daddr { 192.168.1.20/32 } accept",
		"ip saddr 10.8.0.5 ip daddr { 192.168.1.30/32 } accept",
		"ip saddr . ip daddr @wg0_learned ct mark set 0x00415701 accept",
		"ip saddr { 10.8.0.2, 10.8.0.5 } ct mark 0x00415701 accept",
		"ip saddr { 10.8.0.2, 10.8.0.3, 10.8.0.5 } ip daddr { 192.168.1.0/24 } drop",
		"ip6 saddr . ip6 daddr @wg0_learned6 ct mark set 0x00415701 accept",
		"ip6 saddr { fd00:1::2, fd00:1::5 } ct mark 0x00415701 accept",
		"ip6 saddr { fd00:1::2, fd00:1::3, fd00:1::5 } ip6 daddr { fd00:5::/64 } drop",
		"ip saddr . ip daddr @wg1_learned ct mark set 0x00415701 accept",
	)
	// a server without names has none of it
	if strings.Contains(rules, "wg2_learned") || strings.Contains(rules, `iifname "wg2" ip saddr { 10.10.0.2 }`) {
		t.Errorf("names on wg2:\n%s", rules)
	}
	// without the port of the resolver, nothing goes there
	state.ResolverPort = 0
	if rules := Ruleset(state); strings.Contains(rules, "8154") || strings.Contains(rules, "redirect to :0") {
		t.Errorf("no resolver:\n%s", rules)
	}
	if got := LearnedCommand(true, "wg0", Learned{Peer: addr("fd00:1::2"), Address: addr("fd00:5::10")}); got !=
		"add element inet authway wg0_learned6 { fd00:1::2 . fd00:5::10 }" {
		t.Errorf("command: %s", got)
	}
}

// chainOf is the text of a chain of a ruleset, "" when it has none
func chainOf(rules, name string) string {
	start := strings.Index(rules, "\tchain "+name+" {\n")
	if start < 0 {
		return ""
	}
	end := strings.Index(rules[start:], "\n\t}\n")
	if end < 0 {
		return ""
	}
	return rules[start : start+end]
}

// inOrder fails unless each line is in text, after the one before
func inOrder(t *testing.T, text string, lines ...string) {
	t.Helper()
	at := -1
	for _, line := range lines {
		index := strings.Index(text, line)
		if index < 0 || index < at {
			t.Fatalf("%q missing or out of order in:\n%s", line, text)
		}
		at = index
	}
}

// The internet addresses of the names: the stand-in addresses a peer learned lead to them, marked like the other
// learned addresses; the ones it didn't learn lead nowhere. A server whose peers have no names has none of it.
func TestStandIns(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	state := State{
		LoginPort: 8181, RedirectPort: 8180, DNSPort: 8153, ResolverPort: 8154,
		StandInNetwork: prefix("198.18.0.0/16"),
		StandIns: []StandIn{
			{Address: addr("198.18.0.5"), Real: addr("203.0.113.10")},
			{Address: addr("198.18.9.1"), Real: addr("198.51.100.7")},
			// twice, and outside the network: once, and not at all
			{Address: addr("198.18.0.5"), Real: addr("203.0.113.99")},
			{Address: addr("10.0.0.1"), Real: addr("203.0.113.11")},
		},
		Servers: []Server{{
			Interface: "wg0", Gated: true, Address: prefix("10.8.0.1/24"), StandIns: true,
			Networks: []netip.Prefix{prefix("192.168.1.0/24")},
			Peers: []Peer{{Address: addr("10.8.0.2"), Access: []netip.Prefix{}, Names: true,
				Learned: []netip.Addr{addr("192.168.1.10"), addr("198.18.0.5")}}},
		}, {
			Interface: "wg1", Address: prefix("10.9.0.1/24"), StandIns: true, Routed: true,
			Networks: []netip.Prefix{prefix("192.168.2.0/24")},
			Peers:    []Peer{{Address: addr("10.9.0.2"), Access: []netip.Prefix{}, Names: true}},
		}, {
			Interface: "wg2", Address: prefix("10.10.0.1/24"), StandIns: true,
			Networks: []netip.Prefix{prefix("192.168.3.0/24")},
			Peers:    []Peer{{Address: addr("10.10.0.2")}},
		}},
	}
	rules := Ruleset(state)
	inOrder(t, rules,
		"set wg0_learned {\n\t\ttype ipv4_addr . ipv4_addr\n\t\telements = { 10.8.0.2 . 192.168.1.10, 10.8.0.2 . 198.18.0.5 }\n\t}",
		"map stand_ins {\n\t\ttype ipv4_addr : ipv4_addr\n\t\telements = { 198.18.0.5 : 203.0.113.10, 198.18.9.1 : 198.51.100.7 }\n\t}",
		"chain prerouting {",
		`iifname "wg0" ip saddr { 10.8.0.2 } ip saddr @wg0_sessions udp dport 53 redirect to :8154`,
		// logged in on a server with a login, always without one
		`iifname "wg0" ip saddr @wg0_sessions ip daddr 198.18.0.0/16 ip saddr . ip daddr @wg0_learned ct mark set 0x00415701 dnat ip to ip daddr map @stand_ins`,
		`iifname "wg1" ip daddr 198.18.0.0/16 ip saddr . ip daddr @wg1_learned ct mark set 0x00415701 dnat ip to ip daddr map @stand_ins`,
		"chain forward {",
		// out with the address of the container, routed or not: the internet doesn't route the tunnels back
		"chain postrouting {",
		`ip saddr 10.8.0.0/24 oifname != "wg*" masquerade`,
		`ip saddr 10.9.0.0/24 oifname != "wg*" ip daddr != { 192.168.2.0/24 } masquerade`,
	)
	// the untranslated ones, before the rules of the peer: its learned addresses, and the marked connections
	inOrder(t, chainOf(rules, "wg0_forward"),
		`oifname "wg*" drop`,
		"ip daddr 198.18.0.0/16 drop",
		"ip saddr . ip daddr @wg0_learned ct mark set 0x00415701 accept",
		"ip saddr { 10.8.0.2 } ct mark 0x00415701 accept",
	)
	if chain := chainOf(rules, "wg2_forward"); chain == "" || strings.Contains(chain, "198.18") ||
		strings.Contains(rules, `iifname "wg2" ip daddr 198.18`) {
		t.Errorf("stand-ins on wg2, without names:\n%s", rules)
	}
	// none without the network, nor without a server that uses them
	state.StandInNetwork = netip.Prefix{}
	if rules := Ruleset(state); strings.Contains(rules, "198.18.0.0/16") || strings.Contains(rules, StandInMap) {
		t.Errorf("stand-ins without their network:\n%s", rules)
	}
	state.StandInNetwork = prefix("198.18.0.0/16")
	state.Servers = state.Servers[2:]
	if rules := Ruleset(state); strings.Contains(rules, StandInMap) || strings.Contains(rules, "chain prerouting") {
		t.Errorf("stand-ins without names:\n%s", rules)
	}
	if got := StandInCommand(true, StandIn{Address: addr("198.18.0.5"), Real: addr("203.0.113.10")}); got !=
		"add element inet authway stand_ins { 198.18.0.5 : 203.0.113.10 }" {
		t.Errorf("add: %s", got)
	}
	if got := StandInCommand(false, StandIn{Address: addr("198.18.0.5")}); got != "delete element inet authway stand_ins { 198.18.0.5 }" {
		t.Errorf("delete: %s", got)
	}
}
