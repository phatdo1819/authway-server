[Authway Server](../README.md) › High Availability

# High Availability (Warm-Standby Active-Passive)

Authway Server includes **native Active-Passive Warm-Standby replication** built into the server binary, paired with
`keepalived` on the Linux hosts for automatic Virtual IP (VIP) failover:

- **Native Go replication (no SSH keys, no host `sqlite3`, no container restarts)**:
  - The Active node snapshots `authway.db` (`VACUUM INTO`), learned DNS names, cluster VIP settings, and `data/tls/`
    certificates, seals the compressed bundle with **AES-256-GCM + HMAC-SHA256**, and replicates changes to the Passive
    node over `/api/ha/check` and `/api/ha/sync`.
  - Replication triggers automatically within ~400ms of mutations and verifies consistency every `5s` (UI default) or
    `AUTHWAY_HA_INTERVAL` (`10s` CLI default).
  - Node-local UI settings are stored in `data/ha-config.json` (with the shared HA secret sealed using the database master
    encryption key when `secrets-key` / `AUTHWAY_SECRETS_KEY*` is enabled).
- **Warm-Standby live hot-reload**:
  - Passive keeps `authway-server` running (`UP`) at all times, validating snapshots with atomic rollback, replacing
    `authway.db`, updating `data/tls/`, and reloading WireGuard + `nftables` state in memory without restarting.
  - Passive blocks direct mutating Admin Web UI writes (`409 passive_node`) so replication never silently overwrites manual
    edits, and both nodes refuse replication (`409`) if both report `Active` (split-brain protection).
- **`keepalived` VIP failover & VIP-only Web UI enforcement (`deploy/ha/`)**:
  - VRRP VIP management runs on the Linux hosts (`state BACKUP` + `nopreempt`, checking container health every `2s`,
    `fall 2`). On role change, `keepalived` updates `data/ha-role` (`active` / `passive`), which Go picks up within 1s.
  - When **VIP-only Web UI** (`vip_only`) is enabled and the VIP is reachable, physical node logins redirect (`302` /
    `409 use_vip`) to the Virtual IP. If the VIP becomes unreachable or HA is disabled, direct node logins unlock
    automatically so administrators are never locked out.

```text
          Internet / LAN Users & Admins
                       │
      VIP: 192.168.100.250 (keepalived VRRP)
      Port-forward UDP 51820-51829 & router routes -> VIP
               ┌───────┴───────┐
               ▼               ▼
    Node 1 (Active)       Node 2 (Passive)
    192.168.100.108       192.168.100.110
    data/ha-role=active   data/ha-role=passive
    [Go HA Push] ──AES-GCM/HTTPS──▶ [Go Hot-Reload]
```

- **Failover time (RTO)**: ~2–4s for VIP & health switchover, plus ~5–15s for WireGuard peers to re-handshake.
- **Sync interval**: immediate (~400ms) after mutations, plus periodic consistency checks.

## Prerequisites

1. Two Linux hosts on the **same Layer-2 LAN subnet** with Authway Server installed in `/opt/authway-server` (or Layer-2/VLAN
   with Unicast VRRP enabled if multicast `224.0.0.18` is blocked).
2. One unused **Virtual IP (VIP)** in that LAN subnet, e.g. `192.168.100.250/24`.
3. Identical database encryption key (`secrets-key` or `AUTHWAY_SECRETS_KEY*`) on both nodes so Passive can decrypt and
   validate replicated snapshots.
4. Router rules pointing to the **VIP** (not to Node 1's physical IP):
   - Port forward **UDP 51820–51829** to `192.168.100.250`.
   - If using [Routed servers](routed-servers.md), point static tunnel routes (e.g. `10.8.0.0/24 via 192.168.100.250`)
     to the VIP.

## 1. Copy the shared database key

Copy `secrets-key` (if using `compose.secrets.yaml`) from Node 1 to Node 2 before pairing so both nodes share the same
database encryption key:

```sh
sudo rsync -az /opt/authway-server/secrets-key root@192.168.100.110:/opt/authway-server/secrets-key
```

*(Note: `data/tls/cert.pem` and `data/tls/key.pem` replicate automatically from Active to Passive once paired.)*

## 2. Configure & pair nodes in the Web UI (Recommended)

Open **System › High availability › Setup & Pairing** on Node 1 (`https://192.168.100.108:8443`):

1. **Failover mode**: Select **Automatic (VIP / keepalived)** (both nodes follow `data/ha-role`), or pick **Manual Primary /
   Manual Standby** if you want replication without `keepalived`.
2. **Cluster nodes & shared secret**:
   - Enter **This node URL** (e.g. `https://192.168.100.108:8443`) and **Peer node URL** (e.g. `https://192.168.100.110:8443`).
   - Click **Generate secret**.
   - Keep **Also configure Peer node automatically from here** enabled and enter the Peer node's Administrator credentials
     (plus 6-digit authenticator code if 2FA is enabled — credentials are sent once over HTTPS and never stored).
3. **Virtual IP & security**:
   - Enter **Cluster Virtual IP (VIP)** (`192.168.100.250`) and keep **Redirect node logins to VIP** enabled.
   - Click **Pair & enable both nodes**.
   - Optionally click **Test peer connection › Pin peer TLS cert › Save & apply** to lock the peer's leaf SHA-256
     certificate fingerprint.

> You can also configure each node individually in **Setup & Pairing** without auto-provisioning by turning off the
> remote-pair toggle and entering the matching secret on both nodes.

### Environment / Docker Secret alternative (`.env`)

If you prefer static `.env` configuration (overridden if UI settings are saved in `data/ha-config.json`):

```ini
AUTHWAY_HA_PEER=https://192.168.100.110:8443
AUTHWAY_HA_SELF=https://192.168.100.108:8443
AUTHWAY_HA_SECRET_FILE=/run/secrets/authway_ha_secret
AUTHWAY_HA_ROLE=auto
AUTHWAY_HA_VIP=192.168.100.250
AUTHWAY_HA_VIP_ONLY=true
AUTHWAY_HA_INTERVAL=5s
```

Apply `.env` on both nodes with `cd /opt/authway-server && sudo docker compose up -d`.

## 3. Configure `keepalived` on both Linux hosts

Copy the generated commands from **System › High availability › Host VIP (keepalived)** (or configure `/opt/authway-server/ha.env`
with `chmod 600`):

- **Node 1 (`ha.env`)**:
  ```ini
  HA_VIP=192.168.100.250/24
  HA_INTERFACE=eth0
  HA_ROUTER_ID=51
  HA_PRIORITY=150
  HA_AUTH_PASS=<8-char-pass>
  ```
- **Node 2 (`ha.env`)**:
  ```ini
  HA_VIP=192.168.100.250/24
  HA_INTERFACE=eth0
  HA_ROUTER_ID=51
  HA_PRIORITY=100
  HA_AUTH_PASS=<same-8-char-pass>
  ```
  *(Optional on Proxmox / VMware / cloud VLANs blocking multicast: also set `HA_LOCAL_IP` and `HA_PEER_IP` to enable
  Unicast VRRP.)*

Run the installer on **Node 1 first** (so it claims the VIP and sets `data/ha-role=active`), then on **Node 2**:

```sh
sudo /opt/authway-server/deploy/ha/install-ha.sh
ip -4 addr show eth0 | grep 192.168.100.250
```

Within a few seconds, the VIP attaches to Node 1, both direct node IPs redirect to `https://192.168.100.250:8443`, and
**System › High availability** displays **Active Primary (`192.168.100.108`)** and **Standby (`192.168.100.110`) · In sync**.

## Disabling, re-enabling, recovery & failback

- **Cluster-wide Disable HA**: Clicking **Disable HA cluster…** in the Web UI writes `"enabled": false` on both nodes,
  stops VIP redirects, and causes `keepalived` to detach the VIP within ~2–4 seconds so each node can be administered
  directly at its own IP again.
- **Re-enabling after Disable HA**: Clicking **Enable & apply HA** on either node automatically re-enables its previously
  paired peer via `/api/ha/enable` and re-attaches the VIP within ~3–4 seconds (no password needed if the secret is
  unchanged).
- **Node 1 goes down**: `keepalived` enters `FAULT` (or drops VRRP), Node 2 promotes to `MASTER` within ~2–4s, updates
  `data/ha-role` to `active`, attaches `HA_VIP`, resets the session idle window (`activeSince`), and keeps active VPN
  sessions alive.
- **Node 1 comes back online**: Because `keepalived` uses `state BACKUP` + `nopreempt`, **Node 1 stays `Passive`** and
  does not flap the VIP; Node 2 pushes any newer changes back to Node 1 automatically. To move the VIP back cleanly once
  Node 1 shows `In sync`, run `sudo systemctl restart keepalived` on Node 2.

## Troubleshooting & uninstalling

```sh
# Watch HA role changes and replication logs
sudo docker logs -f authway-server | grep -i ha
sudo journalctl -t authway-ha -u keepalived -f

# Simulate an Authway failure on Node 1:
cd /opt/authway-server && sudo docker compose stop authway-server

# Remove keepalived HA from a Linux host without deleting Authway Server data:
sudo /opt/authway-server/deploy/ha/install-ha.sh --uninstall
```

## Zero-downtime rolling upgrades (no source copy on VPN nodes)

Instead of copying source code and running `docker build` on both VPN hosts, use `deploy/ha/upgrade-ha.sh` from your
workstation or CI runner. It automatically detects which node is **Passive**, upgrades it first, verifies health
(rolling back automatically on failure), fails the VIP over cleanly, and then upgrades the former **Active** node.

**Option 1 — Pull a pre-built image from GHCR (recommended):**

Tagging a release (e.g. `git tag v0.5.1 && git push --tags`) triggers `.github/workflows/image.yml` to build and push
`ghcr.io/<owner>/authway-server:0.5.1`. Then run:

```sh
./deploy/ha/upgrade-ha.sh \
  --nodes "root@192.168.100.108,root@192.168.100.110" \
  --image ghcr.io/phatdo1819/authway-server:0.5.1
```

**Option 2 — Build once locally & stream over SSH (no registry needed):**

```sh
./deploy/ha/upgrade-ha.sh \
  --nodes "root@192.168.100.108,root@192.168.100.110" \
  --build
```

Add `--dry-run` to preview the detected Active/Passive order before making any changes, or `--failback` to move the VIP
back to the original Active node after both nodes are upgraded.

**Option 3 — 1-Click Rolling Upgrade directly from the Web UI (no SSH required):**

Running `sudo /opt/authway-server/deploy/ha/install-ha.sh` on both hosts automatically installs `authway-ha-updater.path`
and `authway-ha-updater.service` (restricted to `HA_UPGRADE_REPO`, default `ghcr.io/phatdo1819/authway-server`, without
mounting `docker.sock` into the container). Open **System › High availability** on the Active node (via the VIP), enter
the target version tag (e.g. `0.5.1` or `latest`), and click **Upgrade cluster**.
