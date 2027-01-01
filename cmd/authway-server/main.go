// Authway Server: WireGuard servers whose peers log in with a password and an authenticator code before their
// traffic passes. It speaks the login protocol of Authway, the client for Windows and macOS.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	// run calls its network net
	stdnet "net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/phatdo1819/authway-server/internal/admin"
	"github.com/phatdo1819/authway-server/internal/core"
	"github.com/phatdo1819/authway-server/internal/directory"
	"github.com/phatdo1819/authway-server/internal/flows"
	"github.com/phatdo1819/authway-server/internal/ha"
	"github.com/phatdo1819/authway-server/internal/hostroute"
	"github.com/phatdo1819/authway-server/internal/names"
	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/portal"
	"github.com/phatdo1819/authway-server/internal/secret"
	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/system"
)

// version is the one of this source; a build can add to it, -ldflags "-X main.version=0.6.0+abc1234"
var version = "0.6.0"

type config struct {
	data          string
	adminListen   string
	adminTLS      bool
	adminUser     string
	adminPassword string
	loginPort     int
	redirectPort  int
	dnsPort       int
	resolverPort  int
	standIns      netip.Prefix
	publicHost    string
	logLevel      string
	fakeNetwork   bool
	devPeer       string
	hostRoutes    string
	proxies       []netip.Prefix
	// the key of the secrets in the database, nil without one
	secretsKey []byte
	// Warm-Standby Active-Passive HA replication
	haSelf        string
	haPeer        string
	haSecret      string
	haRole        string
	haRoleFile    string
	haInterval    time.Duration
	haFingerprint string
	haVIP         string
	haVIPOnly     bool
}

func env(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok && value != "" {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) bool {
	value, err := strconv.ParseBool(env(name, strconv.FormatBool(fallback)))
	if err != nil {
		return fallback
	}
	return value
}

func envInt(name string, fallback int) int {
	value, err := strconv.Atoi(env(name, strconv.Itoa(fallback)))
	if err != nil {
		return fallback
	}
	return value
}

func parseConfig(args []string) (config, bool, error) {
	var c config
	flags := flag.NewFlagSet("authway-server", flag.ContinueOnError)
	flags.StringVar(&c.data, "data", env("AUTHWAY_DATA", "/data"), "the folder of the database and of the certificate (AUTHWAY_DATA)")
	flags.StringVar(&c.adminListen, "admin-listen", env("AUTHWAY_ADMIN_LISTEN", ":8443"), "the address of the web UI (AUTHWAY_ADMIN_LISTEN)")
	flags.BoolVar(&c.adminTLS, "admin-tls", envBool("AUTHWAY_ADMIN_TLS", true), "serve the web UI with HTTPS; turn it off only behind a reverse proxy with HTTPS (AUTHWAY_ADMIN_TLS)")
	flags.StringVar(&c.adminUser, "admin-username", env("AUTHWAY_ADMIN_USERNAME", "admin"), "the name of the first administrator (AUTHWAY_ADMIN_USERNAME)")
	flags.IntVar(&c.loginPort, "login-port", envInt("AUTHWAY_LOGIN_PORT", 8181), "the port of the login page on the address of each server (AUTHWAY_LOGIN_PORT)")
	flags.IntVar(&c.redirectPort, "redirect-port", envInt("AUTHWAY_REDIRECT_PORT", 8180), "where the web requests of the peers not logged in are redirected (AUTHWAY_REDIRECT_PORT)")
	flags.IntVar(&c.dnsPort, "dns-port", envInt("AUTHWAY_DNS_PORT", 8153), "where the DNS queries of the peers not logged in are redirected (AUTHWAY_DNS_PORT)")
	flags.IntVar(&c.resolverPort, "resolver-port", envInt("AUTHWAY_RESOLVER_PORT", 8154), "where the DNS queries of the peers with names in their access rules go once they are logged in (AUTHWAY_RESOLVER_PORT)")
	standIns := flags.String("stand-in-network", env("AUTHWAY_STAND_IN_NETWORK", core.DefaultStandIns), "the addresses that stand in for the internet addresses of the names in access rules, an IPv4 network from /8 to /24 that no device uses, or off (AUTHWAY_STAND_IN_NETWORK)")
	flags.StringVar(&c.publicHost, "public-host", env("AUTHWAY_PUBLIC_HOST", ""), "the public name or IP of this server, the default for new WireGuard servers (AUTHWAY_PUBLIC_HOST)")
	flags.StringVar(&c.logLevel, "log-level", env("AUTHWAY_LOG_LEVEL", "info"), "debug, info, warn or error (AUTHWAY_LOG_LEVEL)")
	flags.StringVar(&c.hostRoutes, "host-routes", env("AUTHWAY_HOST_ROUTES", ""), "the folder shared with the helper of compose.host-routes.yaml, which routes the tunnels of the routed servers through the Docker host (AUTHWAY_HOST_ROUTES)")
	flags.StringVar(&c.haPeer, "ha-peer", env("AUTHWAY_HA_PEER", ""), "peer base URL for Warm-Standby Active-Passive HA replication, e.g. https://192.168.100.109:8443 (AUTHWAY_HA_PEER)")
	flags.StringVar(&c.haSelf, "ha-self", env("AUTHWAY_HA_SELF", ""), "optional base URL of this node as reachable by its HA peer, e.g. https://192.168.100.108:8443 (AUTHWAY_HA_SELF)")
	flags.StringVar(&c.haRole, "ha-role", env("AUTHWAY_HA_ROLE", ha.RoleAuto), "HA role: auto (reads ha-role file), active, or passive (AUTHWAY_HA_ROLE)")
	flags.StringVar(&c.haRoleFile, "ha-role-file", env("AUTHWAY_HA_ROLE_FILE", ""), "path to HA role file in auto mode; defaults to <data>/ha-role (AUTHWAY_HA_ROLE_FILE)")
	haIntervalText := flags.String("ha-interval", env("AUTHWAY_HA_INTERVAL", "10s"), "HA replication check interval (AUTHWAY_HA_INTERVAL)")
	flags.StringVar(&c.haFingerprint, "ha-peer-fingerprint", env("AUTHWAY_HA_TLS_FINGERPRINT", ""), "optional peer TLS SHA-256 certificate fingerprint to pin for HA requests (AUTHWAY_HA_TLS_FINGERPRINT)")
	flags.StringVar(&c.haVIP, "ha-vip", env("AUTHWAY_HA_VIP", ""), "optional cluster Virtual IP (or hostname) for VIP-only Web UI login & redirect (AUTHWAY_HA_VIP)")
	flags.BoolVar(&c.haVIPOnly, "ha-vip-only", envBool("AUTHWAY_HA_VIP_ONLY", true), "when ha-vip is set and reachable, redirect physical node Web UI logins to the VIP (AUTHWAY_HA_VIP_ONLY)")
	flags.BoolVar(&c.fakeNetwork, "fake-network", false, "change nothing on the system, to try the web pages on a computer without WireGuard")
	flags.StringVar(&c.devPeer, "dev-peer", "", "with -fake-network: the requests to the login page from this computer count as coming from this peer address")
	proxies := flags.String("trusted-proxies", env("AUTHWAY_TRUSTED_PROXIES", ""), "the reverse proxies in front of the web UI, addresses or networks separated by commas: from them, X-Forwarded-For gives the address of the browser and X-Forwarded-Proto: https keeps the cookie for HTTPS only (AUTHWAY_TRUSTED_PROXIES)")
	showVersion := flags.Bool("version", false, "print the version")
	if err := flags.Parse(args); err != nil {
		return c, false, err
	}
	var err error
	if c.proxies, err = parsePrefixes("-trusted-proxies", *proxies); err != nil {
		return c, false, err
	}
	if text := strings.TrimSpace(*standIns); text != "off" {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 24 {
			return c, false, fmt.Errorf("-stand-in-network: %q is not an IPv4 network from /8 to /24, nor off", text)
		}
		c.standIns = prefix.Masked()
	}
	if *showVersion {
		fmt.Println("authway-server", version)
		return c, true, nil
	}
	// the password of the first administrator is read once: the commands started later (ip, nft) don't get it
	c.adminPassword = os.Getenv("AUTHWAY_ADMIN_PASSWORD")
	os.Unsetenv("AUTHWAY_ADMIN_PASSWORD")
	// the key of the secrets in the database too
	c.secretsKey, err = secretsKeyFromEnvironment()
	os.Unsetenv("AUTHWAY_SECRETS_KEY")
	if err != nil {
		return c, false, err
	}
	c.haSecret, err = haSecretFromEnvironment()
	os.Unsetenv("AUTHWAY_HA_SECRET")
	if err != nil {
		return c, false, err
	}
	if c.haRoleFile == "" {
		c.haRoleFile = filepath.Join(c.data, "ha-role")
	}
	c.haPeer = strings.TrimSpace(c.haPeer)
	if c.haPeer != "" {
		if !strings.HasPrefix(c.haPeer, "https://") && !strings.HasPrefix(c.haPeer, "http://") {
			return c, false, errors.New("AUTHWAY_HA_PEER must start with https:// or http://")
		}
		if _, err := ha.DeriveKeys(c.haSecret); err != nil {
			return c, false, fmt.Errorf("AUTHWAY_HA_PEER requires AUTHWAY_HA_SECRET or AUTHWAY_HA_SECRET_FILE: %w", err)
		}
		switch c.haRole {
		case ha.RoleAuto, ha.RoleActive, ha.RolePassive:
		default:
			return c, false, fmt.Errorf("invalid AUTHWAY_HA_ROLE %q (want auto, active, or passive)", c.haRole)
		}
		c.haInterval, err = time.ParseDuration(strings.TrimSpace(*haIntervalText))
		if err != nil || c.haInterval < 2*time.Second || c.haInterval > time.Hour {
			return c, false, errors.New("AUTHWAY_HA_INTERVAL must be a duration between 2s and 1h")
		}
		if c.haFingerprint != "" {
			norm, err := ha.NormalizeFingerprint(c.haFingerprint)
			if err != nil {
				return c, false, errors.New("AUTHWAY_HA_TLS_FINGERPRINT must be a 64-hex SHA-256 fingerprint")
			}
			c.haFingerprint = norm
		}
	}
	if strings.TrimSpace(c.haVIP) != "" {
		normVIP, err := ha.NormalizeVIPHost(c.haVIP)
		if err != nil {
			return c, false, fmt.Errorf("AUTHWAY_HA_VIP: %w", err)
		}
		c.haVIP = normVIP
	} else {
		c.haVIPOnly = false
	}
	ports := map[int]bool{}
	for _, port := range []int{c.loginPort, c.redirectPort, c.dnsPort, c.resolverPort} {
		if port < 1 || port > 65535 {
			return c, false, errors.New("the ports must be between 1 and 65535")
		}
		ports[port] = true
	}
	if len(ports) != 4 {
		return c, false, errors.New("the login, redirect, DNS and resolver ports must differ")
	}
	if c.devPeer != "" && !c.fakeNetwork {
		return c, false, errors.New("-dev-peer works only with -fake-network")
	}
	return c, false, nil
}

// secretsKey reads the key of AUTHWAY_SECRETS_KEY: 32 random bytes in base64, nil when it's empty
func secretsKey(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != store.SecretsKeySize {
		return nil, errors.New("AUTHWAY_SECRETS_KEY must be 32 random bytes in base64, as head -c 32 /dev/urandom | base64 makes them")
	}
	return key, nil
}

// maxSecretsKeyFile is the most read of the file of AUTHWAY_SECRETS_KEY_FILE: a key is 44 characters, and a path such
// as /dev/urandom must not keep the start reading forever
const maxSecretsKeyFile = 4096

// secretsKeyFromEnvironment reads the key of the secrets in the database: AUTHWAY_SECRETS_KEY, or the file that
// AUTHWAY_SECRETS_KEY_FILE names, a Docker secret say, which keeps the key out of docker inspect and of the
// environment of the process. nil with neither.
func secretsKeyFromEnvironment() ([]byte, error) {
	text := os.Getenv("AUTHWAY_SECRETS_KEY")
	path := strings.TrimSpace(os.Getenv("AUTHWAY_SECRETS_KEY_FILE"))
	if path == "" {
		return secretsKey(text)
	}
	if strings.TrimSpace(text) != "" {
		return nil, errors.New("set AUTHWAY_SECRETS_KEY or AUTHWAY_SECRETS_KEY_FILE, not both")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("AUTHWAY_SECRETS_KEY_FILE: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSecretsKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("AUTHWAY_SECRETS_KEY_FILE: %w", err)
	}
	// an empty file would mean no key: the secrets would stay unencrypted without a word
	if len(data) > maxSecretsKeyFile || strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("AUTHWAY_SECRETS_KEY_FILE: %s must hold the key, 32 random bytes in base64, as head -c 32 /dev/urandom | base64 makes them", path)
	}
	key, err := secretsKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("AUTHWAY_SECRETS_KEY_FILE: %s must hold the key, 32 random bytes in base64, as head -c 32 /dev/urandom | base64 makes them", path)
	}
	return key, nil
}

// secretsProblem says what's wrong with the key of the secrets in the database, and what to do
func secretsProblem(err error) string {
	switch {
	case errors.Is(err, store.ErrSecretsKeyMissing):
		return "they're encrypted: AUTHWAY_SECRETS_KEY, or the file of AUTHWAY_SECRETS_KEY_FILE, must have the key they were encrypted with"
	case errors.Is(err, store.ErrSecretsKeyWrong):
		return "the key of AUTHWAY_SECRETS_KEY or AUTHWAY_SECRETS_KEY_FILE isn't the one they were encrypted with"
	}
	return err.Error()
}

// parsePrefixes reads a list of addresses or networks separated by commas, for the flag name
func parsePrefixes(name, text string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, item := range strings.Split(text, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		address, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an address or a network", name, item)
		}
		address = address.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
	}
	return prefixes, nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "reset-admin-password" || os.Args[1] == "reset-admin-mfa") {
		os.Exit(resetAdmin(os.Args[1], os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "ha-role" {
		os.Exit(setHARole(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "host-routes" {
		os.Exit(hostRoutes(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "schema" {
		os.Exit(schema(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:]))
}

// schema prints the version of the schema of the database of this version of Authway Server, or with -data the one
// of the database in that folder, 0 without one, without changing it: for the install script, while Authway Server is
// stopped.
//
//	authway-server schema [-data folder]
func schema(args []string) int {
	flags := flag.NewFlagSet("schema", flag.ContinueOnError)
	data := flags.String("data", "", "a folder with a database, authway.db: its schema instead")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: authway-server schema [-data folder]")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}
	if *data == "" {
		fmt.Println(store.Schema())
		return 0
	}
	version, err := store.SchemaOf(filepath.Join(*data, "authway.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "can't read the database:", err)
		return 1
	}
	fmt.Println(version)
	return 0
}

// hostRoutes is the helper of compose.host-routes.yaml, on the network of the Docker host: while Authway Server asks
// for them, the routes of the tunnels of its routed servers through the container, and the way through the rules of
// Docker for the connections started from the networks. Stopped, it takes them away.
//
//	authway-server host-routes [-dir folder] [-health]
func hostRoutes(args []string) int {
	flags := flag.NewFlagSet("host-routes", flag.ContinueOnError)
	dir := flags.String("dir", env("AUTHWAY_HOST_ROUTES", "/host-routes"), "the folder shared with Authway Server (AUTHWAY_HOST_ROUTES)")
	health := flags.Bool("health", false, "only tell whether the helper works, for the health check of its container")
	logLevel := flags.String("log-level", env("AUTHWAY_LOG_LEVEL", "info"), "debug, info, warn or error (AUTHWAY_LOG_LEVEL)")
	publicText := flags.String("public", env("AUTHWAY_ROUTE_PUBLIC", ""), "the public tunnel networks to route too, IPv4 or global IPv6, separated by commas: without them, only the private IPv4 and the unique local IPv6 ones (AUTHWAY_ROUTE_PUBLIC)")
	allowText := flags.String("allow", env("AUTHWAY_ROUTE_ALLOW", ""), "the tunnel networks to route even inside or over a route of the host to another network, separated by commas (AUTHWAY_ROUTE_ALLOW)")
	bridgesText := flags.String("bridges", env("AUTHWAY_ROUTE_BRIDGES", ""), "optional comma-separated list of allowed Docker bridge names for container next-hops (AUTHWAY_ROUTE_BRIDGES)")
	viaText := flags.String("via", env("AUTHWAY_ROUTE_VIA", ""), "optional comma-separated list of allowed container address prefixes for route next-hops (AUTHWAY_ROUTE_VIA)")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}
	public, err := parsePrefixes("-public", *publicText)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	allow, err := parsePrefixes("-allow", *allowText)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	allowedVias, err := parsePrefixes("-via", *viaText)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var allowedBridges []string
	for _, part := range strings.Split(*bridgesText, ",") {
		if name := strings.TrimSpace(part); name != "" {
			allowedBridges = append(allowedBridges, name)
		}
	}
	if *health {
		if err := hostroute.Health(*dir, time.Now()); err != nil {
			fmt.Println("unhealthy:", err)
			return 1
		}
		fmt.Println("ok")
		return 0
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	log.Info("starting the helper of the Docker host", "version", version)
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Error("can't create the shared folder", "path", *dir, "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	helper := hostroute.NewHelper(*dir, hostroute.System{}, log)
	helper.Public, helper.Allow = public, allow
	helper.AllowedBridges, helper.AllowedVias = allowedBridges, allowedVias
	helper.Run(ctx)
	return 0
}

// healthcheck asks /healthz of the web UI of this container, for the HEALTHCHECK of the image: 0 when healthy.
//
//	docker exec authway-server authway-server healthcheck
func healthcheck() int {
	host, port, err := stdnet.SplitHostPort(env("AUTHWAY_ADMIN_LISTEN", ":8443"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "AUTHWAY_ADMIN_LISTEN:", err)
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "https"
	if !envBool("AUTHWAY_ADMIN_TLS", true) {
		scheme = "http"
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		// its own certificate, from this host: there's nothing to check, and a certificate of your own has no name
		// for 127.0.0.1
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	response, err := client.Get(scheme + "://" + stdnet.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Println("unhealthy:", err)
		return 1
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	fmt.Println(strings.TrimSpace(string(body)))
	if response.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// newLogger writes to the standard output, the log of the container, and keeps the latest lines for the System page
func newLogger(level string, ring *system.LogRing) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(ring.Handler(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: l})))
}

func run(args []string) int {
	c, done, err := parseConfig(args)
	if done {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ring := system.NewLogRing()
	log := newLogger(c.logLevel, ring)
	log.Info("starting", "version", version)
	if err := os.MkdirAll(c.data, 0o700); err != nil {
		log.Error("can't create the data folder", "path", c.data, "error", err)
		return 1
	}
	// the database holds the keys of the tunnels and the password hashes: only root on the host reads them. Docker
	// creates the folder of a bind mount readable by all
	if err := os.Chmod(c.data, 0o700); err != nil {
		log.Warn("can't make the data folder private", "path", c.data, "error", err)
	}
	var certs *certificates
	if c.adminTLS {
		hostname, _ := os.Hostname()
		var created bool
		if certs, created, err = loadCertificates(filepath.Join(c.data, "tls"), []string{c.publicHost, hostname}, log, nil); err != nil {
			log.Error("can't load the certificate of the web UI", "error", err)
			return 1
		}
		if created {
			log.Info("self-signed certificate made for the web UI: replace tls/cert.pem and tls/key.pem in the data folder with your own, no restart needed")
		}
		// from the host, a source to trust: the browser shows the same before its warning about a self-signed one is
		// accepted
		log.Info("certificate of the web UI", "sha256", certs.info().Fingerprint)
	}
	systemOptions := system.Options{DataDir: c.data, Version: version, Log: ring, Now: time.Now}
	if certs != nil {
		systemOptions.Certificate = certs.info
	}
	// from the start: the uptime of Authway Server and the first lines of its log
	monitor := system.New(systemOptions)
	db, err := store.Open(filepath.Join(c.data, "authway.db"))
	if err != nil {
		log.Error("can't open the database", "error", err)
		return 1
	}
	defer db.Close()
	if m := db.Migrated; m.To != 0 {
		log.Info("the schema of the database changed: the version of before starts again with the copy", "from", m.From,
			"to", m.To, "copy", m.Copy)
	}
	encrypted, err := db.UseSecretsKey(c.secretsKey)
	switch {
	case err != nil:
		log.Error("can't read the secrets of the database", "error", secretsProblem(err))
		return 1
	case c.secretsKey == nil:
		log.Warn("the secrets of the database aren't encrypted: set AUTHWAY_SECRETS_KEY_FILE (recommended) or AUTHWAY_SECRETS_KEY")
	case encrypted > 0:
		log.Info("the secrets of the database are encrypted now", "values", encrypted)
	}
	if copies := db.PlainCopies(); len(copies) > 0 {
		log.Warn("copies of the database made before the encryption keep the secrets unencrypted: delete them once you won't go back to the version of before",
			"copies", strings.Join(copies, ", "))
	}

	var net network.Network
	if c.fakeNetwork {
		log.Warn("fake network: nothing changes on this system, no tunnel works")
		net = network.NewFake()
	} else if net, err = network.NewSystem(log); err != nil {
		log.Error("can't manage the network", "error", err)
		return 1
	}
	defer net.Close()

	if c.hostRoutes != "" {
		if err := os.MkdirAll(c.hostRoutes, 0o700); err != nil {
			log.Error("can't create the folder shared with the helper of the Docker host", "path", c.hostRoutes, "error", err)
			return 1
		}
	}
	options := core.Options{
		LoginPort: c.loginPort, RedirectPort: c.redirectPort, DNSPort: c.dnsPort, ResolverPort: c.resolverPort, PublicHost: c.publicHost,
		StandIns: c.standIns, Lookup: names.Ask, Version: version, Log: log, System: monitor, HostRoutes: c.hostRoutes,
		Directory: directory.LDAP{}, FirstPassword: filepath.Join(c.data, core.FirstPasswordFile),
	}
	adminPort := 8443
	if _, portStr, err := stdnet.SplitHostPort(c.adminListen); err == nil {
		if p, err := strconv.Atoi(portStr); p > 0 && p <= 65535 && err == nil {
			adminPort = p
		}
	}
	adminScheme := "https"
	if !c.adminTLS {
		adminScheme = "http"
	}
	haCfg := &core.HAConfig{
		SelfURL:         c.haSelf,
		PeerURL:         c.haPeer,
		Secret:          c.haSecret,
		Mode:            c.haRole,
		RoleFile:        c.haRoleFile,
		ConfigFile:      filepath.Join(c.data, "ha-config.json"),
		Interval:        c.haInterval,
		TLSFingerprint:  c.haFingerprint,
		VIPHost:         c.haVIP,
		VIPOnly:         c.haVIPOnly,
		AdminListenPort: adminPort,
		AdminScheme:     adminScheme,
	}
	if c.haPeer != "" {
		haCfg.Source = "environment"
		haCfg.HTTPClient = ha.HTTPClient(c.haFingerprint)
	}
	if certs != nil {
		haCfg.CertFingerprint = func() string {
			if info := certs.info(); info != nil {
				return info.Fingerprint
			}
			return ""
		}
		haCfg.TLSPair = certs.export
		haCfg.SaveTLSPair = certs.replace
	}
	options.HA = haCfg
	// the flow logs read the connection tracking of the kernel: not on the fake network
	if !c.fakeNetwork {
		options.Flows, options.FlowBytes = flows.Watch, flows.Accounting
	}
	service, err := core.New(db, net, options)
	if err != nil {
		log.Error("can't start", "error", err)
		return 1
	}
	password, err := service.EnsureAdmin(c.adminUser, c.adminPassword)
	if err != nil {
		log.Error("can't create the first administrator", "error", err)
		return 1
	}
	switch {
	case password != "" && c.adminPassword == "":
		// not the password itself: the log of the container keeps it
		log.Info("first administrator created: its password is in the data folder, in "+core.FirstPasswordFile+
			", until it's changed. Read it with: sudo cat data/"+core.FirstPasswordFile, "user", c.adminUser)
	case password != "":
		log.Info("first administrator created with the password of AUTHWAY_ADMIN_PASSWORD", "user", c.adminUser)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go service.Run(ctx)
	go monitor.Run(ctx)

	var devPeer netip.Addr
	if c.devPeer != "" {
		if devPeer, err = netip.ParseAddr(c.devPeer); err != nil {
			log.Error("invalid -dev-peer", "error", err)
			return 2
		}
		// it looks connected, from this computer
		if fake, ok := net.(*network.Fake); ok {
			fake.SetLive(devPeer)
		}
	}
	// nftables lets only the peers reach these; without it, on the fake network, only this computer
	host := ""
	if c.fakeNetwork {
		host = "127.0.0.1"
	}
	loginAddress := host + ":" + strconv.Itoa(c.loginPort)
	redirectAddress := host + ":" + strconv.Itoa(c.redirectPort)
	dnsAddress := host + ":" + strconv.Itoa(c.dnsPort)
	resolverAddress := host + ":" + strconv.Itoa(c.resolverPort)
	pages := portal.New(service, portal.Options{Log: log, DevPeer: devPeer})
	loginServer := &http.Server{
		Addr:              loginAddress,
		Handler:           pages.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	redirectServer := &http.Server{
		Addr:              redirectAddress,
		Handler:           pages.RedirectHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	adminServer := &http.Server{
		Addr:              c.adminListen,
		Handler:           admin.New(service, admin.Options{Log: log, Secure: c.adminTLS, TrustedProxies: c.proxies}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	if certs != nil {
		// the certificate of now at each handshake: a new pair in the data folder needs no restart
		adminServer.TLSConfig = &tls.Config{GetCertificate: certs.get, MinVersion: tls.VersionTLS12}
		go certs.Run(ctx)
	}

	errs := make(chan error, 5)
	go func() {
		log.Info("login page listening", "address", loginAddress)
		errs <- fmt.Errorf("login page: %w", loginServer.ListenAndServe())
	}()
	go func() {
		errs <- fmt.Errorf("redirect: %w", redirectServer.ListenAndServe())
	}()
	go func() {
		if err := pages.ServeDNS(ctx, dnsAddress); err != nil {
			errs <- fmt.Errorf("DNS answers: %w", err)
		}
	}()
	go func() {
		if err := pages.ServeResolver(ctx, resolverAddress); err != nil {
			errs <- fmt.Errorf("DNS of the peers with names: %w", err)
		}
	}()
	go func() {
		scheme := "http"
		if c.adminTLS {
			scheme = "https"
		}
		log.Info("web UI listening", "address", scheme+"://"+displayAddress(c.adminListen))
		if c.adminTLS {
			errs <- fmt.Errorf("web UI: %w", adminServer.ListenAndServeTLS("", ""))
		} else {
			errs <- fmt.Errorf("web UI: %w", adminServer.ListenAndServe())
		}
	}()

	code := 0
	select {
	case <-ctx.Done():
		log.Info("stopping")
	case err := <-errs:
		log.Error("server stopped", "error", err)
		code = 1
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop()
	loginServer.Shutdown(shutdown)
	redirectServer.Shutdown(shutdown)
	adminServer.Shutdown(shutdown)
	// what a restart must find and only memory holds
	service.Close()
	return code
}

func displayAddress(address string) string {
	if strings.HasPrefix(address, ":") {
		return "<this host>" + address
	}
	return address
}

// resetAdmin helps an administrator locked out, from the Docker host:
//
//	docker exec <container> authway-server reset-admin-password [username]
//	docker exec <container> authway-server reset-admin-mfa [username]
//
// The first gives a new password, printed once and changed at the next login; the second removes the
// authenticator. Without a username: the first administrator with the role Administrator.
func resetAdmin(command string, args []string) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	data := flags.String("data", env("AUTHWAY_DATA", "/data"), "the folder of the database (AUTHWAY_DATA)")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "usage: authway-server %s [-data folder] [username]\n", command)
	}
	if err := flags.Parse(args); err != nil || flags.NArg() > 1 {
		return 2
	}
	db, err := store.Open(filepath.Join(*data, "authway.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "can't open the database:", err)
		return 1
	}
	defer db.Close()
	// the key reads the secrets already encrypted; encrypting them is for the server, as it starts
	_, err = db.UseSecretsKey(nil)
	if errors.Is(err, store.ErrSecretsKeyMissing) {
		var key []byte
		if key, err = secretsKeyFromEnvironment(); err == nil {
			_, err = db.UseSecretsKey(key)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "can't read the secrets of the database:", secretsProblem(err))
		return 1
	}
	admins, err := db.Q().Admins()
	if err != nil {
		fmt.Fprintln(os.Stderr, "can't read the administrators:", err)
		return 1
	}
	var target *store.Admin
	for index := range admins {
		admin := &admins[index]
		if flags.NArg() == 1 {
			if strings.EqualFold(admin.Username, flags.Arg(0)) {
				target = admin
				break
			}
		} else if admin.Role == store.RoleAdmin && (target == nil || target.Disabled && !admin.Disabled) {
			target = admin
		}
	}
	if target == nil {
		fmt.Fprintln(os.Stderr, "no such administrator: start the server once to create the first one")
		return 1
	}
	now := time.Now().Unix()
	if command == "reset-admin-mfa" {
		if err := db.Q().SetAdminTOTP(target.ID, "", now); err != nil {
			fmt.Fprintln(os.Stderr, "can't remove the authenticator:", err)
			return 1
		}
		_ = db.Q().SetMeta("admin_sessions", "")
		if err := db.Q().AddEvent(&store.Event{At: now, Kind: "admin_mfa_removed", Username: target.Username, Detail: "from the command line"}); err != nil {
			fmt.Fprintln(os.Stderr, "warning: can't record the event:", err)
		}
		fmt.Printf("The authenticator of %s is removed: the next login asks only for the password.\n", target.Username)
		return 0
	}
	password := secret.Password(16)
	hash, err := secret.HashPassword(password)
	if err == nil {
		err = db.Q().SetAdminPassword(target.ID, hash, true, now)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "can't change the password:", err)
		return 1
	}
	_ = db.Q().SetMeta("admin_sessions", "")
	if err := db.Q().AddEvent(&store.Event{At: now, Kind: "admin_password_reset", Username: target.Username, Detail: "from the command line"}); err != nil {
		fmt.Fprintln(os.Stderr, "warning: can't record the event:", err)
	}
	fmt.Printf("New password of %s: %s\nThe web UI asks for a new one at the next login, and the open sessions can do nothing else.\n", target.Username, password)
	return 0
}

func haSecretFromEnvironment() (string, error) {
	text := os.Getenv("AUTHWAY_HA_SECRET")
	path := strings.TrimSpace(os.Getenv("AUTHWAY_HA_SECRET_FILE"))
	if path == "" {
		return strings.TrimSpace(text), nil
	}
	if strings.TrimSpace(text) != "" {
		return "", errors.New("set AUTHWAY_HA_SECRET or AUTHWAY_HA_SECRET_FILE, not both")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("AUTHWAY_HA_SECRET_FILE: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSecretsKeyFile+1))
	if err != nil {
		return "", fmt.Errorf("AUTHWAY_HA_SECRET_FILE: %w", err)
	}
	if len(data) > maxSecretsKeyFile || strings.TrimSpace(string(data)) == "" {
		return "", fmt.Errorf("AUTHWAY_HA_SECRET_FILE: %s must hold a non-empty secret", path)
	}
	return strings.TrimSpace(string(data)), nil
}

func setHARole(args []string) int {
	flags := flag.NewFlagSet("ha-role", flag.ContinueOnError)
	data := flags.String("data", env("AUTHWAY_DATA", "/data"), "the folder of the database (AUTHWAY_DATA)")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: authway-server ha-role [-data folder] <active|passive>")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 {
		return 2
	}
	role := strings.ToLower(strings.TrimSpace(flags.Arg(0)))
	if role != ha.RoleActive && role != ha.RolePassive {
		fmt.Fprintln(os.Stderr, "role must be active or passive")
		return 2
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	target := filepath.Join(*data, "ha-role")
	tmp := target + ".new"
	if err := os.WriteFile(tmp, []byte(role+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("HA role set to", role)
	return 0
}
