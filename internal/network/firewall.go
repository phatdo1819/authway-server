package network

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Table is the nftables table of Authway Server. The container has a network of its own, so the table holds all the
// rules of the tunnels; Docker keeps its own tables, which this one never touches.
const Table = "authway"

// DNSRate is the number of DNS queries a second redirected for each server and each IP version before the login;
// the others are rejected like any other traffic of a peer that isn't logged in.
const DNSRate = 100

// SessionSet is the set of the IPv4 addresses of the peers logged in on an interface, SessionSet6 of their IPv6
// addresses. A gated server has both, with an IPv6 network or not: the gate holds for both versions.
func SessionSet(iface string) string {
	return iface + "_sessions"
}

func SessionSet6(iface string) string {
	return iface + "_sessions6"
}

func routeAllSet(iface string) string {
	return iface + "_route_all"
}

func routeAllSet6(iface string) string {
	return iface + "_route_all6"
}

// LearnedSet is the set of the addresses that the peers with names in their access rules learned from DNS, as
// "peer . address", on an interface: IPv4, or IPv6 with ipv6. Only on a server with such peers.
func LearnedSet(iface string, ipv6 bool) string {
	if ipv6 {
		return iface + "_learned6"
	}
	return iface + "_learned"
}

// sessionSetOf is the set of the peers logged in, of a version
func sessionSetOf(iface string, ipv6 bool) string {
	if ipv6 {
		return SessionSet6(iface)
	}
	return SessionSet(iface)
}

// namePeers are the addresses of a version of the peers of a server with names in their access rules, for a set of
// nftables: "" without any
func namePeers(server Server, ipv6 bool) string {
	var list []netip.Addr
	for _, peer := range server.Peers {
		if peer.Names {
			list = append(list, peer.Address, peer.Address6)
		}
	}
	return addresses(list, ipv6)
}

// hasNames tells whether a server has peers with names in their access rules
func hasNames(server Server) bool {
	for _, peer := range server.Peers {
		if peer.Names {
			return true
		}
	}
	return false
}

// learnedElements are the elements of the set of the learned addresses of a version: "peer . address"
func learnedElements(server Server, ipv6 bool) string {
	family := ipFamily{"ip", ipv6}
	var elements []string
	seen := map[string]bool{}
	for _, peer := range server.Peers {
		key := family.address(peer)
		if !peer.Names || !key.IsValid() || key.Is6() != ipv6 {
			continue
		}
		for _, address := range peer.Learned {
			if !address.IsValid() || address.Is6() != ipv6 || address.Is4In6() {
				continue
			}
			element := key.String() + " . " + address.String()
			if !seen[element] {
				seen[element] = true
				elements = append(elements, element)
			}
		}
	}
	return strings.Join(elements, ", ")
}

// learnedPortsElements are the elements of the set of the addresses learned for the names of the rules with some
// ports, of a version
func learnedPortsElements(server Server, ipv6 bool, ports string) string {
	family := ipFamily{"ip", ipv6}
	var elements []string
	seen := map[string]bool{}
	for _, peer := range server.Peers {
		key := family.address(peer)
		if !peer.Names || !key.IsValid() || key.Is6() != ipv6 {
			continue
		}
		for _, address := range peer.LearnedPorts[ports] {
			if !address.IsValid() || address.Is6() != ipv6 || address.Is4In6() {
				continue
			}
			element := key.String() + " . " + address.String()
			if !seen[element] {
				seen[element] = true
				elements = append(elements, element)
			}
		}
	}
	return strings.Join(elements, ", ")
}

// namePorts are the ports of the rules of names with some, of the peers of a server, each once: a set of learned
// addresses for each, sorted by their text
func namePorts(server Server) []Ports {
	var list []Ports
	seen := map[string]bool{}
	for _, peer := range server.Peers {
		if !peer.Names {
			continue
		}
		for _, ports := range peer.NamePorts {
			if text := ports.String(); text != "" && !seen[text] {
				seen[text] = true
				list = append(list, ports)
			}
		}
	}
	slices.SortFunc(list, func(a, b Ports) int { return strings.Compare(a.String(), b.String()) })
	// two texts whose sets would have the same name: the second is left out, its names reach nothing. Out of reach
	// with 64 bits of a hash, but a set declared twice would fail the whole ruleset, and with it every tunnel
	named := map[string]bool{}
	kept := list[:0]
	for _, ports := range list {
		if name := LearnedPortsSet(server.Interface, false, ports.String()); !named[name] {
			named[name] = true
			kept = append(kept, ports)
		}
	}
	return kept
}

// LearnedCommand returns the nftables command that adds or removes a learned address of a peer
func LearnedCommand(add bool, iface string, learned Learned) string {
	verb := "delete"
	if add {
		verb = "add"
	}
	set := LearnedSet(iface, learned.Address.Is6())
	if learned.Ports != "" {
		set = LearnedPortsSet(iface, learned.Address.Is6(), learned.Ports)
	}
	return fmt.Sprintf("%s element inet %s %s { %s . %s }", verb, Table, set, learned.Peer, learned.Address)
}

// StandInMap is the map of the stand-in addresses to the internet addresses they lead to, for all the servers: only
// with a server that uses them.
const StandInMap = "stand_ins"

// usesStandIns tells whether the peers with names of a server reach internet addresses through stand-in addresses
func usesStandIns(state State, server Server) bool {
	return state.StandInNetwork.IsValid() && state.StandInNetwork.Addr().Is4() && server.StandIns && hasNames(server)
}

// standInElements are the elements of the map of the stand-in addresses: "stand-in : internet address", each
// stand-in address once
func standInElements(state State) string {
	var elements []string
	seen := map[netip.Addr]bool{}
	for _, standIn := range state.StandIns {
		if !standIn.Address.Is4() || !standIn.Real.Is4() || !state.StandInNetwork.Contains(standIn.Address) || seen[standIn.Address] {
			continue
		}
		seen[standIn.Address] = true
		elements = append(elements, standIn.Address.String()+" : "+standIn.Real.String())
	}
	return strings.Join(elements, ", ")
}

// StandInCommand returns the nftables command that adds a stand-in address and where it leads, or removes it
func StandInCommand(add bool, standIn StandIn) string {
	if add {
		return fmt.Sprintf("add element inet %s %s { %s : %s }", Table, StandInMap, standIn.Address, standIn.Real)
	}
	return fmt.Sprintf("delete element inet %s %s { %s }", Table, StandInMap, standIn.Address)
}

// Ruleset returns the nftables script that replaces the table at once: the old rules stay until the new ones are
// all in, so there is never a moment without the gate. The sessions are in the script, so they stay too.
//
// Before the login a peer of a gated server reaches the login page and pings its server, nothing else; with
// Redirect its web requests and DNS queries go to the server, which leads them to the login page, and nothing is
// forwarded, so DNS can't carry data out. The checks of the sessions come before the one of the established
// connections: a logout cuts the connections already open.
//
// IPv6 follows the same rules as IPv4, line for line, on the servers with an IPv6 network; the others drop it.
func Ruleset(state State) string {
	var b strings.Builder
	line := func(indent int, format string, args ...any) {
		b.WriteString(strings.Repeat("\t", indent))
		fmt.Fprintf(&b, format, args...)
		b.WriteByte('\n')
	}
	set := func(name, kind, elements string) {
		line(1, "set %s {", name)
		line(2, "type %s", kind)
		if elements != "" {
			line(2, "elements = { %s }", elements)
		}
		line(1, "}")
	}
	redirecting, resolving, standingIn := false, false, false
	for _, server := range state.Servers {
		if server.Gated && server.Redirect {
			redirecting = true
		}
		if state.ResolverPort > 0 && hasNames(server) {
			resolving = true
		}
		if usesStandIns(state, server) {
			standingIn = true
		}
	}

	line(0, "table inet %s", Table)
	line(0, "delete table inet %s", Table)
	line(0, "table inet %s {", Table)

	for _, server := range state.Servers {
		if server.Gated {
			set(SessionSet(server.Interface), "ipv4_addr", addresses(server.Sessions, false))
			set(SessionSet6(server.Interface), "ipv6_addr", addresses(server.Sessions, true))
		}
		var routeAll []netip.Addr
		for _, peer := range server.Peers {
			if peer.RouteAll {
				routeAll = append(routeAll, peer.Address, peer.Address6)
			}
		}
		set(routeAllSet(server.Interface), "ipv4_addr", addresses(routeAll, false))
		if server.IPv6() {
			set(routeAllSet6(server.Interface), "ipv6_addr", addresses(routeAll, true))
		}
		if hasNames(server) {
			set(LearnedSet(server.Interface, false), "ipv4_addr . ipv4_addr", learnedElements(server, false))
			if server.IPv6() {
				set(LearnedSet(server.Interface, true), "ipv6_addr . ipv6_addr", learnedElements(server, true))
			}
			for _, ports := range namePorts(server) {
				text := ports.String()
				set(LearnedPortsSet(server.Interface, false, text), "ipv4_addr . ipv4_addr", learnedPortsElements(server, false, text))
				if server.IPv6() {
					set(LearnedPortsSet(server.Interface, true, text), "ipv6_addr . ipv6_addr", learnedPortsElements(server, true, text))
				}
			}
		}
	}
	if standingIn {
		line(1, "map %s {", StandInMap)
		line(2, "type ipv4_addr : ipv4_addr")
		if elements := standInElements(state); elements != "" {
			line(2, "elements = { %s }", elements)
		}
		line(1, "}")
	}

	// to the server itself
	line(1, "chain input {")
	line(2, "type filter hook input priority filter; policy accept;")
	line(2, `iifname "wg*" jump from_peers`)
	// the login page, the redirects and the DNS of the peers with names only through the tunnels, even when no server
	// uses them: they listen anyway
	if ports := portList(state.LoginPort, state.RedirectPort, state.ResolverPort); ports != "" {
		line(2, "tcp dport %s drop", ports)
	}
	if ports := portList(state.DNSPort, state.ResolverPort); ports != "" {
		line(2, "udp dport %s drop", ports)
	}
	line(1, "}")
	line(1, "chain from_peers {")
	line(2, "ct state established,related accept")
	for _, server := range state.Servers {
		address := server.Address.Addr()
		line(2, "iifname %q ip daddr %s icmp type echo-request accept", server.Interface, address)
		line(2, "iifname %q ip daddr %s tcp dport %d accept", server.Interface, address, state.LoginPort)
		if server.Gated && server.Redirect {
			line(2, "iifname %q ip daddr %s tcp dport %d accept", server.Interface, address, state.RedirectPort)
			line(2, "iifname %q ip daddr %s udp dport %d accept", server.Interface, address, state.DNSPort)
		}
		if server.IPv6() {
			address6 := server.Address6.Addr()
			line(2, "iifname %q ip6 daddr %s icmpv6 type echo-request accept", server.Interface, address6)
			line(2, "iifname %q ip6 daddr %s tcp dport %d accept", server.Interface, address6, state.LoginPort)
			if server.Gated && server.Redirect {
				line(2, "iifname %q ip6 daddr %s tcp dport %d accept", server.Interface, address6, state.RedirectPort)
				line(2, "iifname %q ip6 daddr %s udp dport %d accept", server.Interface, address6, state.DNSPort)
			}
		}
		// the DNS queries of the peers with names, redirected to the server once they're logged in
		if state.ResolverPort > 0 {
			for _, family := range families(server) {
				if peers := namePeers(server, family.ipv6); peers != "" {
					line(2, "iifname %q %s saddr { %s }%s %s daddr %s meta l4proto { tcp, udp } th dport %d accept", server.Interface,
						family.name, peers, loggedIn(server, family), family.name, ownAddress(server, family), state.ResolverPort)
				}
			}
		}
	}
	// a quick answer rather than a timeout: the apps of the peer see at once that nothing is there
	line(2, "meta l4proto tcp reject with tcp reset")
	line(2, "reject with icmpx type admin-prohibited")
	line(1, "}")

	// before the routing: the redirects of the peers that aren't logged in, and the DNS queries of the peers with names
	// that are, to any server, to Authway Server; their connections to the stand-in addresses they learned, to the
	// internet addresses behind them
	if redirecting || resolving || standingIn {
		line(1, "chain prerouting {")
		line(2, "type nat hook prerouting priority dstnat; policy accept;")
		for _, server := range state.Servers {
			if !server.Gated || !server.Redirect {
				continue
			}
			unauthorized := []string{fmt.Sprintf("iifname %q ip saddr != @%s", server.Interface, SessionSet(server.Interface))}
			if server.IPv6() {
				unauthorized = append(unauthorized, fmt.Sprintf("iifname %q ip6 saddr != @%s", server.Interface, SessionSet6(server.Interface)))
			}
			for _, unauth := range unauthorized {
				line(2, "%s udp dport 53 limit rate %d/second redirect to :%d", unauth, DNSRate, state.DNSPort)
				line(2, "%s tcp dport 80 redirect to :%d", unauth, state.RedirectPort)
			}
		}
		for _, server := range state.Servers {
			if state.ResolverPort == 0 {
				break
			}
			for _, family := range families(server) {
				if peers := namePeers(server, family.ipv6); peers != "" {
					match := fmt.Sprintf("iifname %q %s saddr { %s }%s", server.Interface, family.name, peers, loggedIn(server, family))
					line(2, "%s udp dport 53 redirect to :%d", match, state.ResolverPort)
					line(2, "%s tcp dport 53 redirect to :%d", match, state.ResolverPort)
				}
			}
		}
		// marked like the connections to the other learned addresses: they stay open when the stand-in address expires.
		// Those of the names with ports, only for the traffic their ports allow
		for _, server := range state.Servers {
			if usesStandIns(state, server) {
				line(2, "iifname %q%s ip daddr %s ip saddr . ip daddr @%s ct mark set 0x%08x dnat ip to ip daddr map @%s",
					server.Interface, loggedIn(server, ipFamily{"ip", false}), state.StandInNetwork.Masked(),
					LearnedSet(server.Interface, false), LearnedMark, StandInMap)
				for _, ports := range namePorts(server) {
					for _, match := range ports.matches(false) {
						line(2, "iifname %q%s ip daddr %s ip saddr . ip daddr @%s %s ct mark set 0x%08x dnat ip to ip daddr map @%s",
							server.Interface, loggedIn(server, ipFamily{"ip", false}), state.StandInNetwork.Masked(),
							LearnedPortsSet(server.Interface, false, ports.String()), match, LearnedMark, StandInMap)
					}
				}
			}
		}
		line(1, "}")
	}

	// through the server
	line(1, "chain forward {")
	line(2, "type filter hook forward priority filter; policy drop;")
	// what the connection tracking can't place, TCP flags that make no sense or an ICMP error of no connection, has no
	// direction: it would pass the rules that look at it, such as the jump to the rules of a peer to other peers
	line(2, "ct state invalid drop")
	for _, server := range state.Servers {
		if server.Gated {
			// both versions, even without an IPv6 network: a peer not logged in sends nothing through
			for _, unauth := range []string{
				fmt.Sprintf("iifname %q ip saddr != @%s", server.Interface, SessionSet(server.Interface)),
				fmt.Sprintf("iifname %q ip6 saddr != @%s", server.Interface, SessionSet6(server.Interface)),
			} {
				line(2, "%s meta l4proto tcp reject with tcp reset", unauth)
				line(2, "%s reject with icmpx type admin-prohibited", unauth)
			}
			line(2, "oifname %q ip daddr != @%s drop", server.Interface, SessionSet(server.Interface))
			line(2, "oifname %q ip6 daddr != @%s drop", server.Interface, SessionSet6(server.Interface))
		}
	}
	// every packet of a peer goes through the rules of its server, those of the connections already open too: fewer
	// networks or a peer that no longer sends all its traffic cut them at once. Each chain ends with a verdict, so
	// only the answers to the peers reach the rule of the established connections
	for _, server := range state.Servers {
		line(2, "iifname %q jump %s_forward", server.Interface, server.Interface)
	}
	// what comes from outside the tunnels and goes in the way a connection started: the networks of a server with
	// Inbound start connections to its peers, logged in by the rules above. Nothing else reaches a peer but the
	// answers to its own connections, those already open too: Inbound off cuts them at once
	for _, server := range state.Servers {
		if server.Inbound {
			// a peer with access rules: only from its own networks
			for _, family := range families(server) {
				var limited []netip.Addr
				for _, peer := range server.Peers {
					address := family.address(peer)
					if !peer.Limited() || !address.IsValid() {
						continue
					}
					limited = append(limited, address)
					if networks := prefixes(peer.Access, family.ipv6); networks != "" {
						line(2, `iifname != "wg*" oifname %q ct direction original %s daddr %s %s saddr { %s } accept`,
							server.Interface, family.name, address, family.name, networks)
					}
					// the ports of a rule are for the connections the peer starts: what it reaches can start some to it
					for _, rule := range portRules(peer, family) {
						line(2, `iifname != "wg*" oifname %q ct direction original %s daddr %s %s saddr %s accept`,
							server.Interface, family.name, address, family.name, rule.Prefix.Masked())
					}
				}
				// and from the addresses its names had
				if namePeers(server, family.ipv6) != "" {
					line(2, `iifname != "wg*" oifname %q ct direction original %s daddr . %s saddr @%s accept`,
						server.Interface, family.name, family.name, LearnedSet(server.Interface, family.ipv6))
					for _, ports := range namePorts(server) {
						line(2, `iifname != "wg*" oifname %q ct direction original %s daddr . %s saddr @%s accept`,
							server.Interface, family.name, family.name, LearnedPortsSet(server.Interface, family.ipv6, ports.String()))
					}
				}
				if peers := addresses(limited, family.ipv6); peers != "" {
					line(2, "oifname %q ct direction original %s daddr { %s } drop", server.Interface, family.name, peers)
				}
			}
			if networks := prefixes(server.Networks, false); networks != "" {
				line(2, `iifname != "wg*" oifname %q ct direction original ip saddr { %s } accept`, server.Interface, networks)
			}
			if networks := prefixes(server.Networks, true); networks != "" && server.IPv6() {
				line(2, `iifname != "wg*" oifname %q ct direction original ip6 saddr { %s } accept`, server.Interface, networks)
			}
		}
		line(2, "oifname %q ct direction original drop", server.Interface)
	}
	line(2, "ct state established,related accept")
	line(1, "}")
	// the servers whose peers start connections to the peers of each server: these get their answers back
	reachedBy := map[string][]string{}
	present := map[string]bool{}
	for _, server := range state.Servers {
		present[server.Interface] = true
	}
	for _, server := range state.Servers {
		for _, target := range server.Reaches {
			if target != server.Interface && present[target] {
				reachedBy[target] = append(reachedBy[target], server.Interface)
			}
		}
	}
	for _, server := range state.Servers {
		// the peers with access rules of a server whose peers reach others: their connections to other peers go
		// through the rules of each first (see peerRules)
		reachesPeers := server.ClientToClient
		for _, target := range server.Reaches {
			reachesPeers = reachesPeers || target != server.Interface && present[target]
		}
		limitedPeers := reachesPeers && limitedAny(server)
		line(1, "chain %s_forward {", server.Interface)
		if !server.IPv6() {
			line(2, "meta nfproto ipv6 drop")
		}
		if limitedPeers {
			for _, family := range families(server) {
				if peers := limitedAddresses(server, family); peers != "" {
					line(2, `oifname "wg*" ct direction original %s saddr { %s } jump %s_peers`, family.name, peers, server.Interface)
				}
			}
		}
		if server.ClientToClient {
			line(2, "oifname %q accept", server.Interface)
		}
		for _, target := range server.Reaches {
			if target != server.Interface && present[target] {
				line(2, "oifname %q accept", target)
			}
		}
		// the answers of the peers to the connections started by the peers of the servers that reach them
		for _, source := range reachedBy[server.Interface] {
			line(2, "oifname %q ct state established,related accept", source)
		}
		// no other traffic between the peers, nor to the other tunnels
		line(2, `oifname "wg*" drop`)
		if usesStandIns(state, server) {
			// a stand-in address that wasn't translated leads nowhere for this peer: not out to the internet as it is
			line(2, "ip daddr %s drop", state.StandInNetwork.Masked())
		}
		limitedRules(server, line)
		line(2, "ip saddr @%s accept", routeAllSet(server.Interface))
		if server.IPv6() {
			line(2, "ip6 saddr @%s accept", routeAllSet6(server.Interface))
		}
		if networks := prefixes(server.Networks, false); networks != "" {
			line(2, "ip daddr { %s } accept", networks)
		}
		if networks := prefixes(server.Networks, true); networks != "" && server.IPv6() {
			line(2, "ip6 daddr { %s } accept", networks)
		}
		line(2, "drop")
		line(1, "}")
		if limitedPeers {
			peerRules(server, line)
		}
	}

	// what leaves the tunnels goes out with the address of the container, not the ones of the peers: nothing outside
	// routes the tunnels back, IPv6 neither, its addresses are unique local ones. But a routed server: its networks
	// see the peers, their router sends the tunnels back through the container; the internet of its peers with
	// RouteAll still goes out with the address of the container
	line(1, "chain postrouting {")
	line(2, "type nat hook postrouting priority srcnat; policy accept;")
	for _, server := range state.Servers {
		translated := func(family string, tunnel netip.Prefix, ipv6 bool) {
			rule := fmt.Sprintf(`%s saddr %s oifname != "wg*"`, family, tunnel.Masked())
			if networks := prefixes(server.Networks, ipv6); server.Routed && networks != "" {
				rule += fmt.Sprintf(" %s daddr != { %s }", family, networks)
			}
			line(2, "%s masquerade", rule)
		}
		translated("ip", server.Address, false)
		if server.IPv6() {
			translated("ip6", server.Address6, true)
		}
	}
	line(1, "}")

	line(0, "}")
	return b.String()
}

// privateNetworks are the networks that a peer with access rules reaches only when they're in its rules, even when it
// sends all its traffic through the tunnel: the local networks, the Docker networks and the Docker host on them
var (
	privateNetworks = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	privateNetworks6 = []netip.Prefix{netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10")}
)

// ipFamily is a version of IP in the rules: its keyword, and the address of a peer in it
type ipFamily struct {
	name string
	ipv6 bool
}

func (f ipFamily) address(peer Peer) netip.Addr {
	if f.ipv6 {
		return peer.Address6
	}
	return peer.Address
}

// families are the versions the tunnel of a server carries
func families(server Server) []ipFamily {
	if server.IPv6() {
		return []ipFamily{{"ip", false}, {"ip6", true}}
	}
	return []ipFamily{{"ip", false}}
}

// loggedIn is the match of the peers logged in, on a server with a login: "" without one
func loggedIn(server Server, family ipFamily) string {
	if !server.Gated {
		return ""
	}
	return fmt.Sprintf(" %s saddr @%s", family.name, sessionSetOf(server.Interface, family.ipv6))
}

// ownAddress is the address of the server in its tunnel, of a version
func ownAddress(server Server, family ipFamily) netip.Addr {
	if family.ipv6 {
		return server.Address6.Addr()
	}
	return server.Address.Addr()
}

// limitedRules are the rules of the peers with access rules, in the chain of their server before the ones of all its
// peers: their own networks, the DNS servers of the server, and nothing else of the networks of the server nor of
// the private networks. What's left, the internet, follows the rules of all the peers: only with RouteAll.
func limitedRules(server Server, line func(int, string, ...any)) {
	for _, family := range families(server) {
		var limited []netip.Addr
		for _, peer := range server.Peers {
			address := family.address(peer)
			if !peer.Limited() || !address.IsValid() {
				continue
			}
			limited = append(limited, address)
			if networks := prefixes(peer.Access, family.ipv6); networks != "" {
				line(2, "%s saddr %s %s daddr { %s } accept", family.name, address, family.name, networks)
			}
			// a rule with ports: only the traffic they allow
			for _, rule := range portRules(peer, family) {
				for _, match := range rule.Ports.matches(family.ipv6) {
					line(2, "%s saddr %s %s daddr %s %s accept", family.name, address, family.name, rule.Prefix.Masked(), match)
				}
			}
		}
		peers := addresses(limited, family.ipv6)
		if peers == "" {
			continue
		}
		// the addresses learned for the names: a connection opened to one is marked, and stays open once the address
		// expires
		if names := namePeers(server, family.ipv6); names != "" {
			line(2, "%s saddr . %s daddr @%s ct mark set 0x%08x accept", family.name, family.name,
				LearnedSet(server.Interface, family.ipv6), LearnedMark)
			for _, ports := range namePorts(server) {
				for _, match := range ports.matches(family.ipv6) {
					line(2, "%s saddr . %s daddr @%s %s ct mark set 0x%08x accept", family.name, family.name,
						LearnedPortsSet(server.Interface, family.ipv6, ports.String()), match, LearnedMark)
				}
			}
			line(2, "%s saddr { %s } ct mark 0x%08x accept", family.name, names, LearnedMark)
		}
		// the peers ask the DNS servers of the configuration file, wherever they are
		if dns := addresses(server.DNS, family.ipv6); dns != "" {
			line(2, "%s saddr { %s } %s daddr { %s } meta l4proto { tcp, udp } th dport 53 accept",
				family.name, peers, family.name, dns)
		}
		if networks := prefixes(server.Networks, family.ipv6); networks != "" {
			line(2, "%s saddr { %s } %s daddr { %s } drop", family.name, peers, family.name, networks)
		}
		private := privateNetworks
		if family.ipv6 {
			private = privateNetworks6
		}
		line(2, "%s saddr { %s } %s daddr { %s } drop", family.name, peers, family.name, prefixes(private, family.ipv6))
	}
}

// limitedAny tells whether a server has peers with access rules
func limitedAny(server Server) bool {
	for _, peer := range server.Peers {
		if peer.Limited() {
			return true
		}
	}
	return false
}

// limitedAddresses are the addresses of a version of the peers with access rules of a server, as an nftables set
func limitedAddresses(server Server, family ipFamily) string {
	var list []netip.Addr
	for _, peer := range server.Peers {
		if address := family.address(peer); peer.Limited() && address.IsValid() {
			list = append(list, address)
		}
	}
	return addresses(list, family.ipv6)
}

// peerRules is the chain <wg>_peers: the connections that a peer with access rules starts to other peers, where its
// server lets its peers reach others. Those its rules allow go back to the chain of the server (return), where the
// traffic between peers decides as for any peer; the others are dropped. The answers to the connections that other
// peers start to it don't come here.
func peerRules(server Server, line func(int, string, ...any)) {
	line(1, "chain %s_peers {", server.Interface)
	for _, family := range families(server) {
		for _, peer := range server.Peers {
			address := family.address(peer)
			if !peer.Limited() || !address.IsValid() {
				continue
			}
			var all []netip.Prefix
			for _, rule := range peer.ToPeers {
				if !rule.Prefix.IsValid() || rule.Prefix.Addr().Is6() != family.ipv6 || rule.Prefix.Addr().Is4In6() {
					continue
				}
				if rule.Ports.All() {
					all = append(all, rule.Prefix.Masked())
					continue
				}
				for _, match := range rule.Ports.matches(family.ipv6) {
					line(2, "%s saddr %s %s daddr %s %s return", family.name, address, family.name, rule.Prefix.Masked(), match)
				}
			}
			if list := prefixes(all, family.ipv6); list != "" {
				line(2, "%s saddr %s %s daddr { %s } return", family.name, address, family.name, list)
			}
		}
	}
	line(2, "drop")
	line(1, "}")
}

// portRules are the access rules with ports of a peer, of a version
func portRules(peer Peer, family ipFamily) []PortAccess {
	var list []PortAccess
	for _, rule := range peer.AccessPorts {
		if address := rule.Prefix.Addr(); rule.Prefix.IsValid() && address.Is6() == family.ipv6 && !address.Is4In6() {
			list = append(list, rule)
		}
	}
	return list
}

// SessionCommand returns the nftables command that adds or removes a peer logged in, by one of its addresses: the
// set of its version.
func SessionCommand(add bool, iface string, address netip.Addr) string {
	verb := "delete"
	if add {
		verb = "add"
	}
	set := SessionSet(iface)
	if address.Is6() {
		set = SessionSet6(iface)
	}
	return fmt.Sprintf("%s element inet %s %s { %s }", verb, Table, set, address)
}

// portList is a port or a set of ports for nftables, without the ones not set
func portList(ports ...int) string {
	var texts []string
	for _, port := range ports {
		if port > 0 {
			texts = append(texts, fmt.Sprint(port))
		}
	}
	if len(texts) > 1 {
		return "{ " + strings.Join(texts, ", ") + " }"
	}
	return strings.Join(texts, "")
}

// addresses are the elements of a set of one version, without the invalid ones and the duplicates
func addresses(list []netip.Addr, ipv6 bool) string {
	texts := make([]string, 0, len(list))
	seen := map[netip.Addr]bool{}
	for _, address := range list {
		if address.IsValid() && address.Is6() == ipv6 && !address.Is4In6() && !seen[address] {
			seen[address] = true
			texts = append(texts, address.String())
		}
	}
	return strings.Join(texts, ", ")
}

func prefixes(list []netip.Prefix, ipv6 bool) string {
	texts := make([]string, 0, len(list))
	for _, prefix := range list {
		if prefix.IsValid() && prefix.Addr().Is6() == ipv6 && !prefix.Addr().Is4In6() {
			texts = append(texts, prefix.Masked().String())
		}
	}
	return strings.Join(texts, ", ")
}
