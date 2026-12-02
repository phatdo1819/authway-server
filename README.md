# Authway Server

> [!WARNING]
> **A proof of concept written by an AI** (Claude, by Anthropic). Expect bugs. Test it before you rely on it.

Authway Server runs WireGuard servers in Docker, on any Linux host, and puts a login in front of them: the peers of a
server reach nothing but a login page until their user logs in with a password, and optionally the code of an
authenticator app. It has a web UI for the administrators.

![A server's page in the web UI: its settings, then its peers with their status, their devices, their public IPs and their traffic, and a new device waiting for approval](docs/screenshots/servers.png)

## A copied configuration file isn't enough

A plain WireGuard configuration file is a key: anyone with a copy connects, from anywhere, for as long as the peer
exists. Authway Server lets you choose, for each server, how much a copy is worth:

- **The login**, on a server with *password* or *password and authenticator code*: a copy connects, but reaches only
  the login page without the password of the user, and the code of their authenticator app.
- **The lock to the public IP of the login**, on by default: the session pauses whenever the peer sends from
  another public IP than at the login, so a copy used from another network gets nothing while the user is logged
  in.
- **Two devices with the same key**: when the real device and a copy are both on, the session ends, an alert is
  recorded, and the peer can be blocked until an administrator looks at it.
- **Device binding**, with the Authway app: only the computer enrolled for the peer logs in, so the file and the
  password copied to another computer don't. Then Authway gives the peer a WireGuard key of its own: the file, and
  every copy of it, no longer even connects. A new computer can also wait until an administrator approves it.

How each one works: [Protection against copied configuration files](docs/features.md#protection-against-copied-configuration-files).

## The apps

- **[Authway](https://github.com/phatdo1819/authway)**, for Windows, macOS and Linux: imports the configuration file,
  opens its login window by itself when the tunnel comes up, and is the only app for the servers with device binding.
  It also routes the sites that a peer reaches by name, with their real addresses, and takes the peer's new settings
  at each login, without a new file.
- **The official WireGuard apps**, on Windows, macOS, Linux, iOS and Android: on a server with *WireGuard key only*
  they work as with any WireGuard server. On a server with *password* or *password and code*, the user turns the
  tunnel on, then opens any plain `http://` address in a browser, `http://neverssl.com` for example: the login page
  of the server opens, and after the login the tunnel works until the session ends.

Step by step: [Connect a device](docs/first-steps.md#connect-a-device).

## Screenshots

| | |
|---|---|
| [<img src="docs/screenshots/login.png" alt="The VPN login page in a peer's browser: username and password" width="420">](docs/screenshots/login.png) | [<img src="docs/screenshots/peer-access.png" alt="A peer's form: it reaches one address on TCP 3389, a name on TCP 443, and a network on TCP 80 and 443 and ping" width="420">](docs/screenshots/peer-access.png) |
| **The login page**: all a peer reaches until its user logs in | **Access rules**: addresses, networks and names, down to the port |
| [<img src="docs/screenshots/device-approval.png" alt="An administrator is asked to approve a new laptop for a peer, with the public IP it logged in from" width="420">](docs/screenshots/device-approval.png) | [<img src="docs/screenshots/sites-by-name.png" alt="A peer of a server without networks: it reaches crm.example.com and every name under example.net, nothing else" width="420">](docs/screenshots/sites-by-name.png) |
| **Device approval**: a new computer waits until an administrator approves it | **Sites by name**: a server with no networks, for a few internet sites only |
| [<img src="docs/screenshots/server-login.png" alt="A server's form: each session locked to its login IP, two devices detected, device binding, and the help for approving new devices" width="420">](docs/screenshots/server-login.png) | [<img src="docs/screenshots/activity.png" alt="The events: an administrator's logins, a device waiting for approval, a configuration used by two devices, a session paused and resumed" width="420">](docs/screenshots/activity.png) |
| **Shared configurations**: the lock to the login IP, two devices detected, device binding | **Events**: logins, devices, copied configurations, and every change made |
| [<img src="docs/screenshots/flow-logs.png" alt="The flow logs: for each hour, which peer reached which address, name and port, how many connections and how many bytes" width="420">](docs/screenshots/flow-logs.png) | [<img src="docs/screenshots/connections.png" alt="The connection history: each peer, from which public IP, since when, for how long, how many bytes" width="420">](docs/screenshots/connections.png) |
| **Flow logs**: which addresses, names and ports each peer reached | **Connections**: who connected, from where, how long, how much |
| [<img src="docs/screenshots/users.png" alt="The users: their authenticators, their peers, logged in or not, and the ones from Active Directory" width="420">](docs/screenshots/users.png) | [<img src="docs/screenshots/active-directory.png" alt="The Active Directory settings: two domain controllers over LDAPS, the VPN users group, and the last sync" width="420">](docs/screenshots/active-directory.png) |
| **Users**, their authenticators and their peers | **Active Directory**: the members of a group, with their Windows passwords |
| [<img src="docs/screenshots/import.png" alt="Users from CSV rows, checked before the import: three ready to add, and one that already exists, skipped" width="420">](docs/screenshots/import.png) | [<img src="docs/screenshots/system.png" alt="The System page: every check passes, with the host's processors, memory, disk and network" width="420">](docs/screenshots/system.png) |
| **Import**: users from a CSV file, every row checked first | **System**: checks for the most common problems, and the host's resources |

The screenshots show a demo: the users, peers, addresses and host figures are made up.

## What it does

- Several WireGuard servers in one container, with IPv4 and IPv6 in the tunnels, and peers with a configuration file
  and a QR code.
- For each server: the login, the protections against copied files, NAT or routed towards its networks, and the
  traffic between peers. For each peer: all the networks of its server, or only some addresses, networks and names,
  down to some ports, such as TCP 3389 to `10.0.0.5`.
- Sites on the internet by name, such as `app.example.com`: they go through the VPN and see the server's address,
  while the rest of the peer's internet stays direct. A server can even have no networks, just for that.
- A web UI for the users, the peers, who is logged in, the connection history, flow logs of which addresses and ports
  each peer reached, the alerts, every change made, and a System page that checks the host. Users in bulk from a CSV file, and two administrators can edit at once without
  undoing each other's changes.
- Administrators with roles and authenticator apps, a password policy, backups encrypted with a passphrase, and the
  keys and secrets in the database encrypted with a key kept apart from it.

All of it: [Features](docs/features.md).

## Quick start

On a Linux host with WireGuard in its kernel, Linux 5.6 or later:

```sh
git clone https://github.com/phatdo1819/authway-server.git authway-server
cd authway-server
sudo ./install.sh
```

The script installs Docker when it's missing, asks for the address of the host in your local network and for its
public name or IP address, builds and starts Authway Server, and prints the first administrator and its password.
Then open `https://<the address of the host>:8443` and follow the [First steps](docs/first-steps.md).

## Upgrade and go back

```sh
cd authway-server && git pull
sudo ./install.sh              # upgrade: the data and the settings stay
sudo ./install.sh --rollback   # go back to the version before the last upgrade
```

Before an upgrade the script copies the database and keeps the version that ran. When a new version changes the
schema of the database, it copies the database again before changing it, and the version of before can't open it
any more: `--rollback` then puts the copy back, and keeps the newer database aside. Details:
[Upgrade](docs/install.md#upgrade).

## Documentation

| Page | What's in it |
|---|---|
| [Features](docs/features.md) | Everything Authway Server does, server by server and in the web UI |
| [Install](docs/install.md) | What the host needs, the install script and its options, installing by hand, the router, upgrading, uninstalling |
| [First steps](docs/first-steps.md) | From the first login to the first peer, and connecting a device with Authway or a WireGuard app |
| [Good to know](docs/good-to-know.md) | Ports and security, running it, data and backups, administrators, peers and devices, troubleshooting |
| [IPv6](docs/ipv6.md) | IPv6 in the tunnels and on the Docker network |
| [Active Directory](docs/active-directory.md) | Adding VPN users from an Active Directory group, with their Windows passwords |
| [Routed servers](docs/routed-servers.md) | Letting the networks see the address of each peer: through the Docker host, or on macvlan, and switching between NAT and routed |
| [Development](docs/development.md) | Building and testing the source |
| [Design](docs/design.md) | How it works inside |

## Contributing

Everyone is welcome to contribute: bug reports, ideas, fixes, documentation, and tests on other hosts and networks.
The goal is a WireGuard server with a real login that anyone can run, for free, on any Linux host, so every
contribution counts. And since this is a proof of concept written by an AI, reviews of its security are especially
welcome.

Open an issue to report a bug or talk about an idea, or a pull request with a change: [Development](docs/development.md)
explains how to build and test the source.

## License

MIT, see [LICENSE](LICENSE).
