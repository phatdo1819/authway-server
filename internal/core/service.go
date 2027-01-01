// Package core is the logic of Authway Server: the configuration, its checks, the logins and the sessions.
//
// Every change is applied at once: there is no saved configuration waiting to be applied, so what the gate does is
// always what the database says.
package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/phatdo1819/authway-server/internal/directory"
	"github.com/phatdo1819/authway-server/internal/flows"
	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/hostroute"
	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/system"
)

const (
	// a session ends after this long without a handshake: WireGuard makes a new one every 2 minutes while packets
	// flow, and the keepalive of the peers keeps them flowing
	IdleTimeout = 5 * time.Minute
	// WireGuard counts a peer as connected while its last handshake is younger than this
	ConnectedWindow = 3 * time.Minute
	// failed logins: after MaxFailures in LockoutTime from the same public IP, that IP waits LockoutTime. A peer
	// failing PeerFailureFactor times more from any IPs is locked out from all of them, but the IP of its latest
	// login: many IPs don't multiply the attempts
	MaxFailures       = 5
	LockoutTime       = 15 * time.Minute
	PeerFailureFactor = 4
	// two devices using the same key: the endpoint of the peer changes CopyChanges times in CopyWindow, going back
	// to an IP it already had. A device that moves goes only to new IPs
	CopyWindow  = 5 * time.Minute
	CopyChanges = 3
	// while both devices stay on, the copy is seen again and again: one alert an hour is enough
	CopyReportInterval = time.Hour
	// with the strict lock, a session paused this long, its peer sending from another IP than at login, ends: the
	// device that logged in isn't coming back
	PauseLimit = 5 * time.Minute
	// how long the ended sessions, the connections, the events and the alerts stay in the history, by default: a
	// setting, from a day to ten years
	DefaultHistoryDays = 90
	MaxHistoryDays     = 3650
)

// the reasons a session ends, kept in the history
const (
	EndLogout        = "logout"
	EndExpired       = "expired"
	EndIdle          = "idle"
	EndByAdmin       = "ended_by_admin"
	EndPeerChanged   = "peer_changed"
	EndUserChanged   = "user_changed"
	EndServerChanged = "server_changed"
	// the peer sent from another public IP than at login for PauseLimit
	EndEndpointChanged = "endpoint_changed"
	EndCopySuspected   = "copy_suspected"
	EndBlocked         = "blocked"
	// a backup replaced the configuration
	EndRestored = "restored"
	// an administrator revoked the device of the peer or allowed a new one
	EndDeviceChanged = "device_changed"
)

var ErrNotFound = errors.New("not_found")

// ChangedError refuses to save a form over a change made since it opened: another administrator saved the same
// user, peer, server or administrator meanwhile. Current is its view of now, with its version; By made the latest
// change, at At. The web UI shows what changed, keeps what the administrator typed, and saves again with the new
// version.
type ChangedError struct {
	Current any
	By      string
	At      int64
}

func (e *ChangedError) Error() string {
	return "changed since the form opened"
}

// stale tells whether a form opened at version saw an older row than the one of now. 0 checks nothing: a client
// that doesn't send the version saves as before.
func stale(version, current int64) bool {
	return version != 0 && version != current
}

// ValidationError tells which fields are wrong, with a code for each: required, invalid, taken, in_use...
type ValidationError struct {
	Fields map[string]string
	// what's wrong, in words, when a code isn't enough: the content of a backup
	Detail string
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Fields))
	for field, code := range e.Fields {
		parts = append(parts, field+": "+code)
	}
	sort.Strings(parts)
	text := "invalid: " + strings.Join(parts, ", ")
	if e.Detail != "" {
		text += " (" + e.Detail + ")"
	}
	return text
}

type checks struct {
	fields map[string]string
}

func (c *checks) fail(field, code string) {
	if c.fields == nil {
		c.fields = map[string]string{}
	}
	if _, ok := c.fields[field]; !ok {
		c.fields[field] = code
	}
}

func (c *checks) err() error {
	if len(c.fields) == 0 {
		return nil
	}
	return &ValidationError{Fields: c.fields}
}

type Options struct {
	// the TCP port of the login page on the address of each server
	LoginPort int
	// where the web requests and the DNS queries of the peers that aren't logged in are redirected
	RedirectPort int
	DNSPort      int
	// where the DNS queries of the peers with names in their access rules go, once they're logged in, and the port of
	// the DNS servers they're sent on to: 53, another in the tests
	ResolverPort int
	UpstreamPort int
	// the addresses that stand in for the internet addresses of the names in the access rules, IPv4 from /8 to /24:
	// see names.go. Invalid: none, the names reach only their addresses inside the networks of the servers
	StandIns netip.Prefix
	// sends a DNS query to a DNS server and returns its reply, for the exact names of the access rules that Authway
	// Server looks up itself (see lookups.go): names.Ask. Nil: no lookups
	Lookup func(ctx context.Context, server netip.AddrPort, query []byte) ([]byte, error)
	// the public name or address of this server, the default for new WireGuard servers
	PublicHost string
	// the version of Authway Server, written in the backups
	Version string
	Log     *slog.Logger
	// the resources of the host and the latest lines of the log, for the System page: nil, no page
	System *system.Monitor
	// the folder shared with the helper of the Docker host, for the routed servers on a Docker bridge: "", no helper
	HostRoutes string
	// the file of the random password of the first administrator, in the data folder, until it's changed (see
	// firstpassword.go): "", none, EnsureAdmin only returns it
	FirstPassword string
	// reads Active Directory, for its users: nil, no directory
	Directory directory.Client
	// watches the connections of the peers for the flow logs, flows.Watch, and tells whether the kernel counts their
	// bytes, flows.Accounting: nil, no flow logs
	Flows     func(ctx context.Context, each func(flows.Event), lost func()) error
	FlowBytes func() bool
	Now       func() time.Time
	// After runs f once d has passed, time.AfterFunc by default: the tests run it at once
	After func(d time.Duration, f func())
	// HA configures native Active-Passive Warm-Standby replication when non-nil and PeerURL is set.
	HA *HAConfig
}

type Service struct {
	mu       sync.Mutex
	healthMu sync.Mutex
	// applyMu serializes blocking OS/network mutations (nft, ip, hostroute I/O) outside s.mu.
	// Lock order: never acquire applyMu while holding s.mu; always unlock s.mu before locking applyMu.
	applyMu      sync.Mutex
	applySeq     uint64
	applyApplied uint64
	hostSeq      uint64
	hostApplied  uint64
	db      *store.Store
	net     network.Network
	log     *slog.Logger
	now     func() time.Time
	opts        Options
	started     time.Time
	activeSince atomic.Int64

	applyError string
	// set, but working less well: see network.Warning
	applyWarning string
	stats        map[wgtypes.Key]network.PeerStats
	statsAt      time.Time
	// when each peer last sent something, and the keepalive of each server by interface, from the latest state: the
	// status of the peers, connected or not
	activity   map[wgtypes.Key]peerActivity
	keepalives map[string]int
	// why the latest reading of the tunnels failed, for the System page
	statsError string
	pruned     time.Time
	// the latest pass of Tick, for the health check
	ticked time.Time

	failures *loginFailures
	// the endpoints of the peers watched for copies, by peer
	copies map[int64]*copyTrack
	// the periods of the authenticator codes already used, by user: a code works only once
	usedCodes map[int64]map[uint64]time.Time
	// the same for the administrators, and the authenticators they are setting up
	usedAdminCodes    map[int64]map[uint64]time.Time
	pendingTOTP       map[int64]pendingSecret
	totpCheckFailures map[int64][]time.Time
	// counts the restores: a login checked before one doesn't open a session after it
	generation uint64
	// the challenges given to the devices, and the latest alert of each peer for another device
	challenges challenges
	mismatches map[int64]time.Time
	after      func(time.Duration, func())
	// the connection history: the counters of each peer at the latest pass, and when it was
	counters map[int64]peerCounters
	recorded time.Time
	// the helper of the Docker host: its report, and the latest routes asked of it
	hostReader     *hostroute.Reader
	hostWanted     *hostroute.Wanted
	hostWriteError string
	// the addresses of the Docker host for the routers, by tunnel network: written with mu held, read without it
	// by the System page, so hostMu guards them too. Nil until read from the database
	hostMu        sync.Mutex
	hostAddresses map[string]hostAddress
	// Active Directory: one sync at a time (directoryMu, taken before mu), the latest one and when it started (with
	// mu), and a request to look at once whether one is due
	directoryMu     sync.Mutex
	directoryStatus DirectoryStatus
	directorySynced time.Time
	directoryWake   chan struct{}
	// the addresses the peers with names learned from their DNS answers, by peer: see names.go
	learned map[int64]*learnedPeer
	// the stand-in addresses of the internet addresses of names, by stand-in address and by internet address, and a
	// warning when they were all taken, once
	standIns     map[netip.Addr]*standIn
	standInOf    map[netip.Addr]netip.Addr
	standInsFull bool
	// the new stand-in addresses that the names of each peer made lately, by peer: see MaxNewStandIns
	standInShares map[int64]*standInShare
	// the learned and stand-in addresses saved for a restart: changed since, when they were last written, and what
	// was (see namessaved.go)
	namesChanged bool
	namesSavedAt time.Time
	namesSaved   string
	// the exact names of the access rules that Authway Server looks up itself, by server, and a request for a round at
	// once; a restore or a change of the DNS servers counts in lookupsReset, so that lookups started before it don't
	// keep their answers (see lookups.go)
	lookups      map[lookupKey]*lookup
	lookupWake   chan struct{}
	lookupsReset uint64
	// the flow logs (see flowlog.go), with a lock of their own
	flows *flowRecorder
	// native Active-Passive Warm-Standby replication (see ha.go)
	haMu          sync.RWMutex
	haOpts        *HAConfig
	ha            *haManager
	haReload      chan struct{}
	seenEnablesMu  sync.Mutex
	seenEnables    map[string]time.Time
	seenUpgradesMu sync.Mutex
	seenUpgrades   map[string]time.Time
	haUpgradeMu     sync.Mutex
	haUpgrade       ha.ClusterUpgradeStatus
	releaseMu       sync.Mutex
	releaseCache    *ha.ReleaseInfo
	releaseAt       time.Time
	releaseFetching bool
}

// New ends the sessions that can't go on and applies the configuration.
func New(db *store.Store, net network.Network, opts Options) (*Service, error) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LoginPort == 0 {
		opts.LoginPort = 8181
	}
	if opts.RedirectPort == 0 {
		opts.RedirectPort = 8180
	}
	if opts.DNSPort == 0 {
		opts.DNSPort = 8153
	}
	if opts.ResolverPort == 0 {
		opts.ResolverPort = DefaultResolverPort
	}
	if opts.UpstreamPort == 0 {
		opts.UpstreamPort = 53
	}
	if opts.After == nil {
		opts.After = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	}
	s := &Service{
		db:             db,
		net:            net,
		log:            opts.Log,
		now:            opts.Now,
		opts:           opts,
		started:        opts.Now(),
		stats:          map[wgtypes.Key]network.PeerStats{},
		failures:       newLoginFailures(),
		copies:         map[int64]*copyTrack{},
		usedCodes:      map[int64]map[uint64]time.Time{},
		usedAdminCodes: map[int64]map[uint64]time.Time{},
		pendingTOTP:    map[int64]pendingSecret{},
		seenEnables:    map[string]time.Time{},
		seenUpgrades:   map[string]time.Time{},
		challenges:     challenges{},
		mismatches:     map[int64]time.Time{},
		after:          opts.After,
		counters:       map[int64]peerCounters{},
		directoryWake:  make(chan struct{}, 1),
		learned:        map[int64]*learnedPeer{},
		standIns:       map[netip.Addr]*standIn{},
		standInOf:      map[netip.Addr]netip.Addr{},
		standInShares:     map[int64]*standInShare{},
		totpCheckFailures: map[int64][]time.Time{},
		lookups:        map[lookupKey]*lookup{},
		lookupWake:     make(chan struct{}, 1),
		flows:          newFlowRecorder(),
	}
	if opts.HostRoutes != "" {
		s.hostReader = hostroute.NewReader(opts.HostRoutes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadUsedCodesLocked()
	s.loadNamesLocked()
	s.cleanFirstPasswordLocked()
	if err := s.checkSessionsLocked(EndServerChanged); err != nil {
		return nil, err
	}
	// the interfaces are new: their counters start again, the connections of before ended
	if err := db.Q().EndOpenConnections(); err != nil {
		return nil, err
	}
	if validStandIns(opts.StandIns) {
		// a server that had its networks before the stand-in addresses changed: its peers reach no internet name
		if servers, err := db.Q().Servers(); err == nil {
			for index := range servers {
				if !s.standInsOn(&servers[index]) {
					s.log.Warn("the networks of a server overlap the stand-in addresses of internet names: its peers with names reach only the names inside its networks",
						"server", servers[index].Name, "stand_ins", opts.StandIns)
				}
			}
		}
	} else if opts.StandIns.IsValid() {
		s.log.Warn("the stand-in addresses of internet names must be an IPv4 network from /8 to /24: the peers reach no internet name",
			"stand_ins", opts.StandIns)
	}
	if err := s.initHA(); err != nil {
		return nil, err
	}
	s.activeSince.Store(s.started.Unix())
	s.applyLocked()
	return s, nil
}

// LoginPort is the port of the login page.
func (s *Service) LoginPort() int {
	return s.opts.LoginPort
}

// Close writes what only memory holds and a restart must find: the addresses learned for the names. Authway Server
// calls it when it stops.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.namesChanged {
		s.saveNamesLocked()
	}
}

// applyLocked puts the configuration of the database on the system. A failure is kept for the web UI: the rest of
// the configuration still works, and the monitor tries again every few seconds. A warning is kept for the System
// page only: everything is set and works, so it's neither a failure nor tried again before the next change.
func (s *Service) applyLocked() {
	s.syncDevicesLocked()
	defer s.syncHostRoutesLocked()
	// the peers of the flow logs, as they are now
	defer s.configureFlowsLocked()
	// the names to look up may have changed with the configuration, and the versions of the peers and servers that the
	// saved addresses keep
	s.wakeLookups()
	if len(s.learned) > 0 {
		s.namesChanged = true
	}
	s.applySeq++
	// Serialize net.Apply under applyMu and always re-read the newest state under s.mu before calling Apply,
	// preventing stale snapshots from overwriting newer configuration changes out of order.
	s.mu.Unlock()
	s.applyMu.Lock()
	s.mu.Lock()
	for s.applyApplied != s.applySeq {
		seq := s.applySeq
		state, err := s.stateLocked()
		if err == nil {
			s.mu.Unlock()
			err = s.net.Apply(state)
			s.mu.Lock()
		}
		s.applyApplied = seq
		if s.applySeq != seq {
			continue
		}
		warning := ""
		var applied *network.Warning
		if errors.As(err, &applied) {
			warning, err = applied.Error(), nil
			if warning != s.applyWarning {
				s.log.Warn("the configuration is applied, but some of it works less well", "warning", warning)
			}
		}
		s.applyWarning = warning
		if err != nil {
			if s.applyError != err.Error() {
				s.log.Error("can't apply the configuration", "error", err)
			}
			s.applyError = err.Error()
		} else {
			if s.applyError != "" {
				s.log.Info("the configuration is applied again")
			}
			s.applyError = ""
		}
		break
	}
	s.applyMu.Unlock()
	s.haWakeLocked()
}

func (s *Service) stateLocked() (network.State, error) {
	q := s.db.Q()
	state := network.State{LoginPort: s.opts.LoginPort, RedirectPort: s.opts.RedirectPort, DNSPort: s.opts.DNSPort,
		ResolverPort: s.opts.ResolverPort}
	if validStandIns(s.opts.StandIns) {
		state.StandInNetwork = s.opts.StandIns.Masked()
		state.StandIns = s.standInListLocked()
	}
	servers, err := q.Servers()
	if err != nil {
		return state, err
	}
	sessions, err := q.OpenSessions()
	if err != nil {
		return state, err
	}
	interfaces := map[int64]string{}
	keepalives := map[string]int{}
	for _, server := range servers {
		if server.Enabled {
			interfaces[server.ID] = server.Interface
			keepalives[server.Interface] = server.Keepalive
		}
	}
	s.keepalives = keepalives
	// the access rules to other peers: their addresses, inside the VPN networks
	tunnels := tunnelsOf(servers)
	for _, server := range servers {
		if !server.Enabled {
			continue
		}
		key, err := wgtypes.ParseKey(server.PrivateKey)
		if err != nil {
			return state, fmt.Errorf("server %s: %w", server.Name, err)
		}
		tunnel, err := netip.ParsePrefix(server.Network)
		if err != nil {
			return state, fmt.Errorf("server %s: %w", server.Name, err)
		}
		entry := network.Server{
			Interface:      server.Interface,
			ListenPort:     server.ListenPort,
			PrivateKey:     key,
			Address:        netip.PrefixFrom(serverAddress(tunnel), tunnel.Bits()),
			MTU:            server.MTU,
			Gated:          server.Gated(),
			Redirect:       server.Gated() && server.Redirect,
			ClientToClient: server.ClientToClient,
			Routed:         server.Routed,
			Inbound:        server.Routed && server.Inbound,
			StandIns:       s.standInsOn(&server),
		}
		tunnel6 := tunnel6Of(&server)
		if tunnel6.IsValid() {
			entry.Address6 = netip.PrefixFrom(serverAddress(tunnel6), tunnel6.Bits())
		}
		// a disabled or deleted target has no interface: nothing to reach
		for _, id := range server.ReachableServers {
			if name, ok := interfaces[id]; ok && id != server.ID {
				entry.Reaches = append(entry.Reaches, name)
			}
		}
		for _, text := range server.Networks {
			if prefix, err := netip.ParsePrefix(text); err == nil {
				entry.Networks = append(entry.Networks, prefix)
			}
		}
		for _, text := range server.DNS {
			if address, err := netip.ParseAddr(text); err == nil {
				entry.DNS = append(entry.DNS, address)
			}
		}
		peers, err := q.Peers(server.ID)
		if err != nil {
			return state, err
		}
		for _, peer := range peers {
			if !peer.Enabled {
				continue
			}
			// once its device gave it a key of its own, only that key connects: not the configuration file
			key := peer.PublicKey
			if server.DeviceBinding && peer.DeviceKey != "" {
				key = peer.DeviceKey
			}
			public, err1 := wgtypes.ParseKey(key)
			preshared, err2 := wgtypes.ParseKey(peer.PresharedKey)
			address, err3 := netip.ParseAddr(peer.Address)
			if err := errors.Join(err1, err2, err3); err != nil {
				return state, fmt.Errorf("peer %s of %s: %w", peer.Name, server.Name, err)
			}
			// invalid without an IPv6 network
			other, _ := address6(tunnel.Masked(), tunnel6, address)
			// names in its rules: the addresses they had in its DNS answers
			named := hasNames(peer.Access)
			var learned []netip.Addr
			var learnedPorts map[string][]netip.Addr
			var namePorts []network.Ports
			if named {
				learned, learnedPorts = s.learnedLocked(peer.ID)
				namePorts = namePortsOf(peer.Access)
			}
			entry.Peers = append(entry.Peers, network.Peer{
				PublicKey: public, PresharedKey: preshared, Address: address, Address6: other, RouteAll: peer.RouteAll,
				Access: peerAccess(&peer, entry.Networks), AccessPorts: peerPortAccess(&peer, entry.Networks),
				ToPeers: peerToPeers(&peer, tunnels),
				Names:   named, Learned: learned, NamePorts: namePorts, LearnedPorts: learnedPorts,
			})
		}
		for _, session := range sessions {
			// a paused session keeps its peer out until it resumes
			if session.ServerID == server.ID && session.PausedAt == 0 {
				entry.Sessions = append(entry.Sessions, addressesOf(&server, session.Address)...)
			}
		}
		state.Servers = append(state.Servers, entry)
	}
	return state, nil
}

// checkSessionsLocked ends the open sessions that no longer match the configuration: the server, the peer or the
// user changed or are gone. It doesn't apply: the callers do.
func (s *Service) checkSessionsLocked(reason string) error {
	q := s.db.Q()
	sessions, err := q.OpenSessions()
	if err != nil {
		return err
	}
	now := s.now()
	for _, session := range sessions {
		why := ""
		server, err := q.Server(session.ServerID)
		peer, err2 := q.Peer(session.PeerID)
		user, err3 := q.User(session.UserID)
		switch {
		case now.Unix() >= session.ExpiresAt:
			why = EndExpired
		case err != nil || !server.Enabled || !server.Gated():
			why = EndServerChanged
		case err2 != nil || !peer.Enabled || peer.ServerID != server.ID || peer.Address != session.Address || peer.UserID != session.UserID:
			why = EndPeerChanged
		case peer.Blocked:
			why = EndBlocked
		case err3 != nil || user.Disabled:
			why = EndUserChanged
		}
		if why != "" {
			if reason != "" && why != EndExpired {
				why = reason
			}
			s.endSessionLocked(session, why, false)
		}
	}
	return nil
}

// endSessionLocked closes a session in the database and in the gate. When the gate can't drop the peer alone,
// applyOnError applies the whole configuration; the callers that apply it next anyway pass false.
func (s *Service) endSessionLocked(session store.Session, reason string, applyOnError bool) {
	if err := s.db.Q().EndSession(session.ID, s.now().Unix(), reason); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("can't end a session", "user", session.Username, "error", err)
	}
	s.log.Info("session ended", "user", session.Username, "server", session.ServerName, "peer", session.PeerName,
		"address", session.Address, "reason", reason)
	server, err := s.db.Q().Server(session.ServerID)
	if err != nil {
		// a server deleted: the next apply drops its whole set
		return
	}
	addresses := addressesOf(server, session.Address)
	if len(addresses) == 0 {
		return
	}
	if err := s.net.RemoveSession(server.Interface, addresses...); err != nil {
		s.log.Error("can't close the gate of a peer, applying the whole configuration", "address", session.Address, "error", err)
		if applyOnError {
			s.applyLocked()
		}
	}
}

// endSessionsLocked ends the open sessions that match, and says how many
func (s *Service) endSessionsLocked(match func(store.Session) bool, reason string) int {
	sessions, err := s.db.Q().OpenSessions()
	if err != nil {
		s.log.Error("can't read the sessions", "error", err)
		return 0
	}
	ended := 0
	for _, session := range sessions {
		if match(session) {
			s.endSessionLocked(session, reason, true)
			ended++
		}
	}
	return ended
}

func (s *Service) eventLocked(event store.Event) {
	event.At = s.now().Unix()
	if err := s.db.Q().AddEvent(&event); err != nil {
		s.log.Error("can't save an event", "kind", event.Kind, "error", err)
		return
	}
	s.haWakeLocked()
}

// serverAddress is the address of the server in its tunnel network: the first one.
func serverAddress(tunnel netip.Prefix) netip.Addr {
	return tunnel.Masked().Addr().Next()
}

// lastAddress is the broadcast address of an IPv4 network.
func lastAddress(prefix netip.Prefix) netip.Addr {
	bytes := prefix.Masked().Addr().As4()
	value := uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
	value |= (uint32(1) << (32 - prefix.Bits())) - 1
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

// peerAddress tells whether an address can go to a peer of the network: not the network, the broadcast or the
// address of the server.
func peerAddress(tunnel netip.Prefix, address netip.Addr) bool {
	tunnel = tunnel.Masked()
	return address.Is4() && tunnel.Contains(address) && address != tunnel.Addr() && address != lastAddress(tunnel) &&
		address != serverAddress(tunnel)
}
