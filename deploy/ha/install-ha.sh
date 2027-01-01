#!/bin/sh
# Configure Warm-Standby Active-Passive VIP failover (keepalived) for Authway Server.
# Data replication itself runs natively inside Authway Server (AUTHWAY_HA_PEER / AUTHWAY_HA_SECRET).
# Usage: sudo ./deploy/ha/install-ha.sh [--env /opt/authway-server/ha.env] [--updater-only [--dir /opt/authway-server] [--repo ghcr.io/...]] [--uninstall]
set -eu

ENV_FILE=/opt/authway-server/ha.env
UNINSTALL=no
UPDATER_ONLY=no
OPT_DIR=""
OPT_REPO=""

while [ $# -gt 0 ]; do
	case "$1" in
	--env) [ -n "${2:-}" ] || { echo "--env requires a path" >&2; exit 2; }; ENV_FILE=$2; shift 2 ;;
	--env=*) ENV_FILE=${1#*=}; shift ;;
	--dir) [ -n "${2:-}" ] || { echo "--dir requires a path" >&2; exit 2; }; OPT_DIR=$2; shift 2 ;;
	--dir=*) OPT_DIR=${1#*=}; shift ;;
	--repo) [ -n "${2:-}" ] || { echo "--repo requires an image repository" >&2; exit 2; }; OPT_REPO=$2; shift 2 ;;
	--repo=*) OPT_REPO=${1#*=}; shift ;;
	--updater-only) UPDATER_ONLY=yes; shift ;;
	--uninstall) UNINSTALL=yes; shift ;;
	-h | --help)
		cat <<'EOF'
Usage: sudo ./deploy/ha/install-ha.sh [options]

Options:
  --env PATH        Path to ha.env (default: /opt/authway-server/ha.env)
  --updater-only    Standalone mode: install ONLY the 1-click Web UI host updater
                    (authway-ha-updater.path/.service), without keepalived or ha.env
  --dir PATH        Authway Server directory for --updater-only (default: /opt/authway-server)
  --repo REPO       Container image repo for --updater-only (default: ghcr.io/phatdo1819/authway-server)
  --uninstall       Remove installed systemd units and keepalived HA config
                    (combine with --updater-only to remove only the updater units)

In full HA mode (default), installs keepalived (state BACKUP + nopreempt + health check),
sysctl ip_nonlocal_bind, and the host rolling updater.
EOF
		exit 0
		;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
done

[ "$(uname -s)" = Linux ] || { echo "Linux is required" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0 $*" >&2; exit 1; }

if [ "$UNINSTALL" = yes ]; then
	TARGET_DIR="${OPT_DIR:-/opt/authway-server}"
	if [ "$UPDATER_ONLY" = yes ]; then
		systemctl disable --now authway-ha-updater.path authway-ha-updater.service >/dev/null 2>&1 || true
		rm -f /etc/systemd/system/authway-ha-updater.path /etc/systemd/system/authway-ha-updater.service "${TARGET_DIR}/data/upgrade-agent.json"
		systemctl daemon-reload >/dev/null 2>&1 || true
		echo "Authway Server host updater removed (Authway Server data and containers kept)."
		exit 0
	fi
	systemctl disable --now keepalived authway-ha-updater.path authway-ha-updater.service >/dev/null 2>&1 || true
	rm -f /run/authway-ha-fault /etc/sysctl.d/99-authway-ha.conf /etc/keepalived/keepalived.conf /etc/systemd/system/keepalived.service.d/99-authway-ha.conf \
		/etc/systemd/system/authway-ha-updater.path /etc/systemd/system/authway-ha-updater.service "${TARGET_DIR}/data/upgrade-agent.json"
	rmdir /etc/systemd/system/keepalived.service.d 2>/dev/null || true
	systemctl daemon-reload >/dev/null 2>&1 || true
	sysctl --system >/dev/null 2>&1 || true
	echo "keepalived HA configuration removed (Authway Server data, ha-role, and containers kept)."
	exit 0
fi

install_updater_units() {
	printf '%s' "$HA_DIR" | grep -Eq '^/[a-zA-Z0-9_./-]+$' || {
		echo "Invalid HA_DIR '$HA_DIR' (must be a clean absolute path)" >&2; exit 1;
	}
	printf '%s' "$HA_UPGRADE_REPO" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[A-Za-z0-9._-]+)+$' || {
		echo "Invalid HA_UPGRADE_REPO '$HA_UPGRADE_REPO'" >&2; exit 1;
	}
	[ -f "${HA_DIR}/deploy/ha/authway-ha-updater.sh" ] || {
		echo "Missing ${HA_DIR}/deploy/ha/authway-ha-updater.sh" >&2; exit 1;
	}
	chmod 750 "${HA_DIR}/deploy/ha/authway-ha-updater.sh"
	chown root:root "${HA_DIR}/deploy/ha/authway-ha-updater.sh"

	cat >/etc/systemd/system/authway-ha-updater.service <<EOF
[Unit]
Description=Authway Server Host Rolling Updater
After=docker.service
Wants=docker.service

[Service]
Type=oneshot
Environment=HA_ENV=${ENV_FILE}
Environment=HA_DIR=${HA_DIR}
Environment=HA_UPGRADE_REPO=${HA_UPGRADE_REPO}
ExecStart=${HA_DIR}/deploy/ha/authway-ha-updater.sh
EOF

	cat >/etc/systemd/system/authway-ha-updater.path <<EOF
[Unit]
Description=Watch for Authway Server Web UI upgrade requests

[Path]
PathExists=${HA_DIR}/data/upgrade-request.json

[Install]
WantedBy=multi-user.target
EOF

	mkdir -p "${HA_DIR}/data"
	printf '{"installed":true,"repo":"%s","updated_at":%s}\n' "$HA_UPGRADE_REPO" "$(date +%s)" > "${HA_DIR}/data/upgrade-agent.json"
	chmod 644 "${HA_DIR}/data/upgrade-agent.json"
}

if [ "$UPDATER_ONLY" = yes ]; then
	if [ -r "$ENV_FILE" ]; then
		# shellcheck disable=SC1090
		. "$ENV_FILE"
	fi
	HA_DIR="${OPT_DIR:-${HA_DIR:-/opt/authway-server}}"
	HA_UPGRADE_REPO="${OPT_REPO:-${HA_UPGRADE_REPO:-ghcr.io/phatdo1819/authway-server}}"
	install_updater_units
	systemctl daemon-reload
	systemctl enable --now authway-ha-updater.path
	echo ""
	echo "Authway Server standalone host updater configured:"
	echo "  Directory:  ${HA_DIR}"
	echo "  Repository: ${HA_UPGRADE_REPO}"
	echo "  Watcher:    systemctl status authway-ha-updater.path"
	echo "  Logs:       journalctl -t authway-ha-updater -f"
	exit 0
fi

[ -r "$ENV_FILE" ] || {
	echo "Missing $ENV_FILE. Copy deploy/ha/ha.env.example to $ENV_FILE (chmod 0600) and fill it in first." >&2
	exit 1
}
chmod 600 "$ENV_FILE"
# shellcheck disable=SC1090
. "$ENV_FILE"

HA_DIR="${HA_DIR:-/opt/authway-server}"
HA_ROUTER_ID="${HA_ROUTER_ID:-51}"
HA_PRIORITY="${HA_PRIORITY:-100}"
HA_LOCAL_IP="${HA_LOCAL_IP:-}"
HA_PEER_IP="${HA_PEER_IP:-}"
VIP_IP="${HA_VIP%%/*}"

# Strict validation to prevent config or shell injection in keepalived.conf and systemd drop-ins.
[ -n "${HA_VIP:-}" ] || { echo "HA_VIP is required in $ENV_FILE (e.g. 192.168.100.110/24)" >&2; exit 1; }
printf '%s' "$HA_VIP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([0-9]|[12][0-9]|3[0-2])$' || {
	echo "Invalid HA_VIP '$HA_VIP' (expected IPv4/CIDR, e.g. 192.168.100.110/24)" >&2; exit 1;
}
[ -n "${HA_INTERFACE:-}" ] || { echo "HA_INTERFACE is required in $ENV_FILE (e.g. eth0)" >&2; exit 1; }
printf '%s' "$HA_INTERFACE" | grep -Eq '^[a-zA-Z0-9_.:-]+$' || {
	echo "Invalid HA_INTERFACE '$HA_INTERFACE'" >&2; exit 1;
}
printf '%s' "$HA_ROUTER_ID" | grep -Eq '^[0-9]+$' && [ "$HA_ROUTER_ID" -ge 1 ] && [ "$HA_ROUTER_ID" -le 255 ] || {
	echo "HA_ROUTER_ID must be an integer between 1 and 255" >&2; exit 1;
}
printf '%s' "$HA_PRIORITY" | grep -Eq '^[0-9]+$' && [ "$HA_PRIORITY" -ge 1 ] && [ "$HA_PRIORITY" -le 254 ] || {
	echo "HA_PRIORITY must be an integer between 1 and 254" >&2; exit 1;
}
[ -n "${HA_AUTH_PASS:-}" ] || { echo "HA_AUTH_PASS is required in $ENV_FILE (up to 8 characters)" >&2; exit 1; }
printf '%s' "$HA_AUTH_PASS" | grep -Eq '^[A-Za-z0-9._:@+=/-]+$' || {
	echo "HA_AUTH_PASS must contain only printable ASCII characters without spaces or quotes" >&2; exit 1;
}
if [ "${#HA_AUTH_PASS}" -gt 8 ]; then
	echo "Warning: VRRP auth_pass is truncated to 8 characters by keepalived." >&2
fi
printf '%s' "$HA_DIR" | grep -Eq '^/[a-zA-Z0-9_./-]+$' || {
	echo "Invalid HA_DIR '$HA_DIR' (must be a clean absolute path)" >&2; exit 1;
}
if [ -n "$HA_LOCAL_IP" ] || [ -n "$HA_PEER_IP" ]; then
	printf '%s' "$HA_LOCAL_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || {
		echo "HA_LOCAL_IP must be a valid IPv4 address when using unicast VRRP" >&2; exit 1;
	}
	printf '%s' "$HA_PEER_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || {
		echo "HA_PEER_IP must be a valid IPv4 address when using unicast VRRP" >&2; exit 1;
	}
fi

[ -d "$HA_DIR/deploy/ha" ] || { echo "Missing $HA_DIR/deploy/ha scripts" >&2; exit 1; }
ip link show "$HA_INTERFACE" >/dev/null 2>&1 || { echo "Interface $HA_INTERFACE not found on this host" >&2; exit 1; }

if command -v apt-get >/dev/null 2>&1; then
	DEBIAN_FRONTEND=noninteractive apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq keepalived >/dev/null
elif command -v dnf >/dev/null 2>&1; then
	dnf install -y -q keepalived >/dev/null
elif command -v yum >/dev/null 2>&1; then
	yum install -y -q keepalived >/dev/null
else
	command -v keepalived >/dev/null 2>&1 || { echo "Install keepalived first" >&2; exit 1; }
fi

chmod 755 "$HA_DIR" "$HA_DIR/deploy" "$HA_DIR/deploy/ha" 2>/dev/null || chmod go-w "$HA_DIR" "$HA_DIR/deploy" "$HA_DIR/deploy/ha"
chmod 750 "$HA_DIR"/deploy/ha/*.sh
chown root:root "$HA_DIR" "$HA_DIR/deploy" "$HA_DIR/deploy/ha" "$HA_DIR"/deploy/ha/*.sh "$ENV_FILE"

# Default ha-role to passive before keepalived decides MASTER/BACKUP.
if [ ! -f "${HA_DIR}/data/ha-role" ] && [ -d "${HA_DIR}/data" ]; then
	printf 'passive\n' > "${HA_DIR}/data/ha-role"
	chmod 600 "${HA_DIR}/data/ha-role"
fi

# Allow binding HA_VIP before VIP arrives on Warm-Standby nodes if AUTHWAY_UI_ADDRESS=VIP.
cat >/etc/sysctl.d/99-authway-ha.conf <<'EOF'
net.ipv4.ip_nonlocal_bind = 1
EOF
sysctl -q -p /etc/sysctl.d/99-authway-ha.conf

mkdir -p /etc/keepalived
PASS_8=$(printf '%.8s' "$HA_AUTH_PASS")
UNICAST_BLOCK=""
if [ -n "$HA_LOCAL_IP" ] && [ -n "$HA_PEER_IP" ]; then
	UNICAST_BLOCK=$(printf '\n    unicast_src_ip %s\n    unicast_peer {\n        %s\n    }\n' "$HA_LOCAL_IP" "$HA_PEER_IP")
fi

cat >/etc/keepalived/keepalived.conf <<EOF
global_defs {
    enable_script_security
    script_user root
}

vrrp_script chk_authway {
    script "${HA_DIR}/deploy/ha/authway-ha-check.sh"
    interval 2
    timeout 4
    fall 2
    rise 2
}

vrrp_instance AUTHWAY_VI {
    state BACKUP
    interface ${HA_INTERFACE}
    virtual_router_id ${HA_ROUTER_ID}
    priority ${HA_PRIORITY}
    advert_int 1
    nopreempt${UNICAST_BLOCK}

    authentication {
        auth_type PASS
        auth_pass ${PASS_8}
    }

    virtual_ipaddress {
        ${HA_VIP}
    }

    track_script {
        chk_authway
    }

    notify "${HA_DIR}/deploy/ha/authway-ha-notify.sh"
}
EOF
chmod 600 /etc/keepalived/keepalived.conf
keepalived -t -f /etc/keepalived/keepalived.conf

# Start keepalived after Docker on reboot and recover cleanly from unexpected crashes (SIGKILL).
mkdir -p /etc/systemd/system/keepalived.service.d
cat >/etc/systemd/system/keepalived.service.d/99-authway-ha.conf <<EOF
[Unit]
After=network-online.target docker.service
Wants=network-online.target docker.service

[Service]
Restart=always
RestartSec=2
ExecStartPre=-${HA_DIR}/deploy/ha/authway-ha-notify.sh INSTANCE AUTHWAY_VI STOP
ExecStopPost=-${HA_DIR}/deploy/ha/authway-ha-notify.sh INSTANCE AUTHWAY_VI STOP
EOF

HA_UPGRADE_REPO="${OPT_REPO:-${HA_UPGRADE_REPO:-ghcr.io/phatdo1819/authway-server}}"
install_updater_units

systemctl daemon-reload
systemctl enable --now keepalived authway-ha-updater.path

echo ""
echo "Authway Server Warm-Standby HA configured:"
echo "  VIP:        ${HA_VIP} on ${HA_INTERFACE} (router_id=${HA_ROUTER_ID}, priority=${HA_PRIORITY}, nopreempt)"
if [ -n "$HA_LOCAL_IP" ] && [ -n "$HA_PEER_IP" ]; then
	echo "  VRRP mode:  unicast (${HA_LOCAL_IP} <-> ${HA_PEER_IP})"
else
	echo "  VRRP mode:  multicast (set HA_LOCAL_IP and HA_PEER_IP in $ENV_FILE for unicast)"
fi
echo "  Role file:  ${HA_DIR}/data/ha-role"
echo "  Check:      systemctl status keepalived"
echo "  Logs:       journalctl -t authway-ha -u keepalived -f"
echo "  VIP holder: ip -4 addr show ${HA_INTERFACE} | grep ${VIP_IP}"
