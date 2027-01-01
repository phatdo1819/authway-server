[Authway Server](../README.md) › Good to know

# Good to know

## Ports and security

- **Ports**: compose.yaml publishes the UDP ports 51820 to 51829, for 10 servers, and 8443 for the web UI. Change
  them there. A server whose port Docker publishes under another number has a **Public port** in its advanced
  settings. By default `compose.yaml` binds 8443 to `127.0.0.1` (fail-closed) unless `AUTHWAY_UI_ADDRESS` is set in
  `.env`; binding `0.0.0.0` exposes the web UI on every address of the host, and Docker's NAT rules come before a
  firewall such as ufw.
- **The web UI is for your local network**: don't forward 8443 from the internet. To use your own certificate,
  replace `data/tls/cert.pem` and `data/tls/key.pem`: no restart needed.
- **Behind a reverse proxy with HTTPS**: set `AUTHWAY_ADMIN_TLS=false` and `AUTHWAY_TRUSTED_PROXIES` to the address
  of the proxy, as seen by the container (addresses or networks, separated by commas). From it, `X-Forwarded-For`
  gives the address of the browser, for the failed logins and the events, and `X-Forwarded-Proto: https` keeps the
  cookie for HTTPS only. Without it, every browser looks like the proxy: 10 failed logins from anyone lock everyone
  out for 15 minutes.
- **The container has no right but NET_ADMIN**, for the WireGuard interfaces and the firewall rules inside its own
  network: compose.yaml drops all the others, forbids gaining new ones and makes its system read-only, so it writes
  only in `./data` and a `/tmp` in memory. Docker creates `./data` for root; a folder made by another user before
  the first start can't be written: `sudo chown root: data`.
- **It needs a network of its own**, as compose.yaml gives it (or macvlan, or the helper of the routed servers).
  It refuses to start in the Docker host's network (`network_mode: host`), which it recognizes by its bridges such
  as `docker0`: there it would remove the host's own WireGuard interfaces and block the traffic the host forwards for
  its other containers.
- **The networks behind the server see the address of the Docker host**, not the ones of the peers: the traffic is
  masqueraded twice, by Authway Server and by Docker. For the addresses of the peers, see
  [Routed servers](routed-servers.md).
- **"Send all the traffic through the tunnel"** on a peer lets it reach everything the host reaches, the internet
  and the Docker networks included: the Docker host itself, its other containers, and the web UI at the host's
  address. Give such a peer access rules to keep it to the internet and the networks you list: a peer with access
  rules reaches no other private network. The other peers reach only the networks of their server.
- **Traffic between peers** is off by default. The peers of a server reach the peers of another server only when
  the server lists it (**Edit > Traffic between peers**), and only that way: for both ways, each one lists the other.
  When the list changes, the peers that don't send all their traffic through the tunnel need their file again: it
  routes the networks of the linked servers.

## Running it

- **Health**: `docker ps` shows *healthy* or *unhealthy*. The check (`authway-server healthcheck`, every 30 seconds)
  asks `https://127.0.0.1:8443/healthz`, which answers 503 with what fails: `configuration` (not applied),
  `tunnels` (WireGuard can't be read), `database`, `stuck` (the loop of the sessions). It needs no login and says
  nothing else. Docker doesn't restart an unhealthy container by itself: a monitoring tool can.
- **The log of the container** keeps 3 files of 10 MB at most (`logging` in compose.yaml). The latest lines are also
  on the **System** page, in its **Log** tab.
- **The version** is at the bottom of the menu and on the System page: the one of the source, or what you give at
  the build to tell builds apart: `AUTHWAY_VERSION=0.6.0+$(git rev-parse --short HEAD) docker compose build`.
- **A published image**: `.github/workflows/image.yml` builds the image for amd64 and arm64 and publishes it on the
  GitHub Container Registry of the repository at each tag `v<version>` (the version of `cmd/authway-server/main.go`).
  To use it instead of building, replace `build:` in compose.yaml with `image: ghcr.io/phatdo1819/authway-server:0.6.0`.
- **The certificate of the web UI**: the self-signed one is valid 2 years and made again 30 days before its end (the
  browsers then warn once more). Its SHA-256 fingerprint is in the log at every start and every new certificate
  (`docker compose logs authway-server | grep sha256`), and on the System page: before you accept the browser's
  warning, check that the fingerprint it shows is the same. Your own `data/tls/cert.pem` and `data/tls/key.pem`
  are loaded within a minute, without a restart; a pair that doesn't load leaves the one before in use. Yours is
  never replaced: the System page warns 30 days before it expires. Delete both files to get a self-signed one again.
- **The System page** shows the host as the container sees it: the processors, the memory and the load are the ones
  of the whole host, the interfaces are the ones of the container (`eth0` carries the tunnels and the web UI, each
  `wg` interface the traffic of the peers inside their tunnels), and the disk is the one of `./data`. Its history is
  kept in memory and starts again with the container. The clock check compares the server with the computer of the
  browser too: authenticator codes fail past 30 seconds of difference.

## Data, backups and history

- **The data** is in `./data`: the database `authway.db` and the certificate, with the users, the devices and the
  history. Keep the folder private, and its copies too: a backup of the host, or a snapshot of its virtual machine,
  holds the same.
- **The secrets in the database** are encrypted with a key kept apart from the data folder: the private keys of the
  servers and of the peers, their preshared keys, the secrets of the authenticators and the password of the Active
  Directory service account. A copy of the data folder without the key gives none of them. `install.sh` makes the key
  once, in the file `secrets-key` next to compose.yaml, which only root reads (an install made before keeps it in
  `.env`, see below); by hand, add `AUTHWAY_SECRETS_KEY=` and the output of `head -c 32 /dev/urandom | base64` to
  `.env`, then run `docker compose up -d`. Authway Server encrypts the secrets as it starts, and from then on it starts
  only with that key:
  - **Keep a copy of the key** away from this host, with the passphrase of your backups for example. Without it the
    database can't be used; an encrypted backup restores without it, on this host or a new one.
  - **Copies made before the encryption** keep the secrets unencrypted: the `data/pre-upgrade-<date>` copies of
    `install.sh` and `data/before-schema<N>-<date>`. The System page lists them: delete them once you won't go back
    to the version of before.
  - **Without a key**, Authway Server keeps the secrets unencrypted, as earlier versions did, and the System page
    warns.
  - **The key as a file**, as `install.sh` does: an environment variable shows in `docker inspect`, and in
    `/proc/1/environ` of the container even after Authway Server takes it out of its own environment. The file
    `secrets-key` goes to the container as a Docker secret, by `compose.secrets.yaml`, which `COMPOSE_FILE` in `.env`
    lists. To move a key that's in `.env` there, in the install folder:

    ```sh
    sudo sh -c 'umask 077; sed -n "s/^AUTHWAY_SECRETS_KEY=//p" .env > secrets-key'
    sudo sed -i '/^AUTHWAY_SECRETS_KEY=/d' .env
    sudo sed -i 's/^COMPOSE_FILE=.*/&:compose.secrets.yaml/' .env   # or add COMPOSE_FILE=compose.yaml:compose.secrets.yaml
    sudo docker compose up -d
    ```

    Setting both `AUTHWAY_SECRETS_KEY` and `AUTHWAY_SECRETS_KEY_FILE` stops the start, and so does a file without a
    key: an empty one would leave the secrets unencrypted without a word. The `reset-admin-*` commands read the key
    the same way. `install.sh` keeps `secrets-key` at each upgrade, and never puts it in the image.
  - **A lost key**: put it back from a copy of `secrets-key` or `.env`. Without one, start Authway Server with an
    empty data folder and restore an encrypted backup: a new key doesn't open a database encrypted with another one.
- **Backups**: **Settings > Backup and restore** downloads the whole configuration (servers and their keys, peers,
  users with their passwords and authenticators, the devices enrolled, administrators, settings) in a file encrypted
  with a passphrase that you choose, at least 12 characters. Keep the passphrase apart from the file: without it nobody can restore
  the backup. A restore, on this host or on a new one, replaces the whole configuration: the open sessions end, every
  administrator is logged out and logs in again with the accounts of the backup. The history of the logins and of
  the connections, the events and the alerts aren't in the backup, nor the certificate of the web UI. On a new host, log in with the first password
  in `data/first-admin-password`, choose a new one, then restore: the peers connect again with their configuration
  files, as long as the host has the same public address and ports.
- **The history** (logins, connections, events, alerts) stays 90 days by default: **Settings > General > History**, from 1 day
  to 10 years. Fewer days delete the older rows within seconds.
- **Flow logs** are off until you turn them on in **Settings > General > Flow logs**: *Internal traffic* records the
  connections of the peers to the networks of their server, to other peers and to the names of their access rules;
  *All traffic* also the internet of the peers that send all their traffic through the VPN, which makes many more
  rows. Each row is the connections of one peer to one address and port during one hour. Authway Server reads the
  connection tracking of the kernel and writes the rows once a minute, so the tunnels aren't slowed down. A
  connection's bytes are counted when the kernel forgets it, about 2 minutes after it closes, and only with
  `net.netfilter.nf_conntrack_acct=1` in the `sysctls` of `compose.yaml`, which has it since this version: an older
  `compose.yaml` kept by an update needs that line, then `docker compose up -d`. They're kept 90 days by default, 1 to
  365, and a million rows at most, about 180 MB: past it, the oldest hours go first. With internal traffic, 100 peers
  make a few thousand rows a day. Not in the backups. The System page says when they can't be recorded, when they
  miss connections because the server is too busy, and when they're nearly full.

## Administrators

- **Two administrators editing the same thing**: the second one to save is told who saved first, and what. Their
  changes come into the form, yours stay, and where you both changed the same field the form keeps yours until you
  choose theirs. Nothing is saved until you save again.
- **The roles**: an Operator gets the configuration files of the peers (their private keys) and sets up the
  authenticators of the users; a Read-only administrator gets neither. Only Administrators change the servers, the
  settings and the administrators. The last active Administrator can't be removed, demoted or disabled, and nobody
  changes their own role.
- **A lost administrator password or authenticator**: another Administrator gives a new password or removes the
  authenticator in **Administrators**, so keep at least two Administrators. Without another one, on the host:
  `docker exec authway-server authway-server reset-admin-password [username]` prints a new password, changed at the
  next login, and `docker exec authway-server authway-server reset-admin-mfa [username]` removes the authenticator.
  Without a username, they act on the first Administrator.

## Peers and devices

- **Access rules**: in the menu of a peer, **Edit > Networks it reaches > Only some of them**, addresses or networks
  inside the ones of the server, or names (below). They apply at once, to the connections already open too. The peer
  still asks the DNS servers of the server, wherever they are, on port 53 only; its configuration file routes its
  networks and those DNS servers. When the form says the file changes, the Authway app (0.4.0 or later) takes the new
  settings by itself at its next login; for the WireGuard apps, download the file again. The server can't drop a
  network that a peer still reaches part of: change the peer first.
- **Access rules and the traffic between peers**: where a server lets its peers reach each other or the peers of
  other servers, a peer with access rules starts connections only to the peers whose VPN addresses its rules list,
  such as `10.8.0.5`, or `10.8.0.0/24` for all of them, with ports if you want. Without such a rule it reaches no
  other peer. The other peers still reach it, as the traffic between peers allows, and it answers them.
- **Ports in the access rules**: each rule of the peer's form has three columns: the address, network or name, the
  traffic (**All traffic**, **TCP**, **UDP**, **TCP and UDP**, or **Ping (ICMP)**), and the ports: one such as `3389`,
  several such as `80, 443`, or a range such as `8000-8090`, up to 32 in a rule. Empty ports are all the ports of that
  protocol. For TCP 3389 to `10.0.0.5` and ping to it too, add two rows with the same address. **All traffic** allows
  everything, as before. The API and the backups keep a rule as text, the ports after the address:
  `10.0.0.5/32 tcp/3389 icmp`, `files.corp.lan tcp/445`, `10.0.0.0/24 tcp/80,443 udp/53`, or `tcp` alone for every
  TCP port. The ports limit the
  connections the peer starts: on a routed server with **Networks can connect to peers**, the addresses of a rule can
  still start connections to the peer. The configuration file doesn't change with the ports.
- **Names in the access rules**: a rule can also be a name, `files.corp.lan`, or `*.corp.lan` for every name under
  `corp.lan`. The device then uses Authway Server as its DNS server, which asks the server's DNS servers. Each answer
  for one of the peer's names lets it reach the addresses given, for as long as the answer holds and 10 minutes more.
  Connections opened meanwhile stay open; new ones need a new answer, which the device asks for by itself. What the
  peers learned survives a restart of Authway Server. Changing a peer's rules closes only the names whose rule
  changed (removed, or with other ports), and the connections to them; its other names and their connections stay
  open. A name that changed works again at the device's next DNS answer, at once for an exact name inside your
  networks, which Authway Server looks up itself. A private address outside the server's networks doesn't go
  through the VPN: add its network to the server.
- **Internal domains** (**Settings > General > Names in access rules**): whoever controls the DNS of a name in a
  rule decides which addresses it gives. Someone who can add a name under `*.partner.com`, or the contractor whose own
  domain is in their rules, could point it at an address of your networks and reach it. List the domains of your own
  DNS there, such as `corp.lan` and `corp.example.com` (each covers every name under it): only names under them then
  open addresses inside the servers' networks, and other names only reach the internet. Changing the list closes at
  once what other names had opened. Empty, every name can open them, and the System page warns while peers have
  names. A wildcard under your own domain is still only as safe as who can add names there: in Active Directory,
  any domain user can by default.
- **Exact names are looked up by Authway Server too**: for `files.corp.lan`, but not `*.corp.lan`, Authway Server asks
  the DNS servers itself while the peer is logged in (always, on a server without a login), and keeps the addresses
  inside your networks open. A device that kept an older answer, or that uses DNS over HTTPS as some browsers do,
  still reaches them. Such a device can't reach the names of a wildcard inside your networks, and its internet names
  go out directly.
- **Sites on the internet by name**, such as `app.example.com`, go through the VPN too, so the site sees the server's
  public address. The Authway app routes their real addresses itself, IPv6 too when the VPN has IPv6. The other
  WireGuard apps get a stand-in address from 198.18.0.0/16 instead, which their configuration file sends through the
  VPN, and the server passes the connections on to the real address. That works over IPv4 only, and `ping` shows the
  stand-in address. If your devices already use 198.18.0.0/16, set `AUTHWAY_STAND_IN_NETWORK` to another network, or
  to `off`, in the `environment` of `compose.override.yaml`. A server without networks takes names alone: its peers
  send just those sites through the VPN.
- **Wildcards** cover every name under them, including the ones users can create, as in Active Directory's DNS by
  default. Use exact names for the hosts that matter. A wildcard doesn't cover its own name: `*.corp.lan` leaves out
  `corp.lan`, which in Active Directory gives the addresses of every domain controller. Add `corp.lan` too if the
  peer needs it; the peer form reminds you.
- **Import**: **Users > Import** reads a CSV file, from a spreadsheet saved as *CSV UTF-8*, with a header that names
  its columns in any order: `username`, `full_name` and `password`, the last two optional. Each row adds a user, as
  **Add user** does. An import never changes a user: a username already there stops the import, or, with **Skip the
  users that already exist**, its row is skipped, to import an updated list again. **Download a template**
  gives an example. Each row is shown with the user it adds or what's wrong, and nothing is added until every row is
  right. The passwords left empty are made, shown once and downloaded as CSV: give each user their own, apart from
  the configuration file. Then give each user a peer on its server. At most 500 rows a file.
- **The configuration file** is named after the server and the peer, `ABC-test22.conf`: the WireGuard apps name the
  tunnel after it, at most 32 characters, so long names are cut. A file imported again under another name is a
  second tunnel in the app: remove the old one.

- **Device binding needs Authway**, on Windows, macOS or Linux, and 0.2.0 or later for the WireGuard key of the
  device: the browser and the WireGuard apps can't sign the login. The first computer that logs in for a peer is
  enrolled, during 72 hours by default (**Settings > Logins > Device binding**). After a reinstall or for a new
  computer, choose **Replace the device** in the menu of the
  peer: the next computer that logs in is enrolled. **Revoke the device** leaves the peer without one until you
  allow a new one. Turning binding on logs out the peers of the server: they log in again from their computer.
- **Approving new devices**: with **New devices need approval** in the form of a peer, its first computer logs in
  with the right password and code, then waits: the peer's row shows *Waiting for approval*, with the computer's name
  and public IP, and the page says so. **Approve** enrolls it, and the user logs in again on it. **Reject** forgets
  it, and the next computer that logs in waits in its place; if you don't know the computer, also change the user's
  password. While one computer waits, no other one takes its place. The server's **New peers need approval for their
  device** is what the peers you add get; each peer keeps its own choice. Turned off for a peer, the computer that
  waits is enrolled at its next login. The Authway app 0.4.0 or later says the computer waits; an older one says that
  no device can enroll.
- **The WireGuard key of the device**: once Authway gave it, a configuration file downloaded again doesn't connect,
  even on the same computer. Replace the device, or give the peer new keys, to start again with a file. Until the
  computer is enrolled, a copy of the file still connects, like without binding: it just can't log in.
- **Keepalive**: the peers send a keepalive every 25 seconds by default. With it off, an idle peer makes no handshake
  and its session ends after 5 minutes.
- **Connected or offline**: a peer shows *Connected* while it sends something at least every two keepalives, so it
  shows offline within a minute of leaving (55 seconds with 25 seconds of keepalive), and while its latest
  handshake is younger than 3 minutes. Without a keepalive an idle device sends nothing: only the handshake counts,
  and a device that left shows offline after up to 3 minutes.
- **Last handshake, or Seen**: WireGuard forgets the handshakes when Authway Server starts again, at an upgrade say.
  Until a peer connects again, its row shows *Seen* and the time and public IP from the connection history; *never*
  only for a peer that never connected.
- **The lock to the public IP and phones**: a phone that moves from Wi-Fi to 4G gets a new public IP, so its session
  pauses and the user logs in again. Turn the lock off for the servers of devices that move a lot: the session then
  follows the device, but a copy used while the real device is off keeps it.
- **Two devices behind the same NAT** share a public IP: the lock and the detection can't tell them apart. The same for
  two devices of one IPv6 network: their addresses count by their `/64`, since a device changes its own IPv6 address
  in its network over the day.

## Troubleshooting

- **"Unknown device type"** in the log: the host kernel has no WireGuard module. Run `sudo modprobe wireguard` on the
  host, or update its kernel.
- **Look at the tunnels**: `docker exec authway-server wg show`.
- **The networks of a routed server stopped answering**: the System page says why. After a change of the address of
  the Docker host, the router needs the new route: see
  [Routed servers](routed-servers.md#through-the-docker-host).
