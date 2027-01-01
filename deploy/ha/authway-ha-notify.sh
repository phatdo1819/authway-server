#!/bin/sh
# Keepalived notify script for Authway Server Warm-Standby HA.
# Atomically updates <HA_DIR>/data/ha-role ("active" or "passive") so Go switches replication role
# within 1 second, and ensures the container is running and healthy when promoted to MASTER.
# Invoked by keepalived with: <GROUP|INSTANCE> <NAME> <MASTER|BACKUP|FAULT|STOP> [PRIORITY]
set -eu

STATE="${3:-UNKNOWN}"
ENV_FILE="${HA_ENV:-/opt/authway-server/ha.env}"
HA_DIR="${HA_DIR:-/opt/authway-server}"
if [ -r "$ENV_FILE" ]; then
	# shellcheck disable=SC1090
	. "$ENV_FILE"
fi

alert() {
	logger -t authway-ha -p user.warning "$1" || true
	if [ -n "${HA_ALERT_CMD:-}" ]; then
		"$HA_ALERT_CMD" "$1" >/dev/null 2>&1 || true
	fi
}

write_role() {
	role="$1"
	mkdir -p "${HA_DIR}/data"
	tmp=$(mktemp "${HA_DIR}/data/.ha-role.XXXXXX")
	printf '%s\n' "$role" > "$tmp"
	chmod 600 "$tmp"
	sync "$tmp" 2>/dev/null || true
	mv -f "$tmp" "${HA_DIR}/data/ha-role"
}

case "$STATE" in
MASTER)
	rm -f /run/authway-ha-fault
	logger -t authway-ha "transitioned to MASTER (Active): verifying containers"
	if ! "${HA_DIR}/deploy/ha/authway-ha-check.sh" >/dev/null 2>&1; then
		cd "$HA_DIR"
		cf=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' authway-server 2>/dev/null || true)
		compose_up_ok=no
		if [ -n "$cf" ] && ! grep -Eq '^COMPOSE_FILE=' "${HA_DIR}/.env" 2>/dev/null; then
			old_ifs=$IFS; IFS=','; set -- $cf; IFS=$old_ifs
			args=""
			for f in "$@"; do
				[ -f "$f" ] && args="$args -f $f"
			done
			# shellcheck disable=SC2086
			if docker compose $args up -d --no-build >/dev/null 2>&1; then
				compose_up_ok=yes
			fi
		elif docker compose up -d --no-build >/dev/null 2>&1; then
			compose_up_ok=yes
		fi
		if [ "$compose_up_ok" != "yes" ]; then
			touch /run/authway-ha-fault
			write_role passive
			alert "CRITICAL: failed to start authway-server on MASTER failover"
			exit 1
		fi
		ok=no
		for _ in $(seq 1 15); do
			if "${HA_DIR}/deploy/ha/authway-ha-check.sh" >/dev/null 2>&1; then
				ok=yes
				break
			fi
			sleep 1
		done
		if [ "$ok" != "yes" ]; then
			touch /run/authway-ha-fault
			write_role passive
			alert "CRITICAL: authway-server unhealthy after MASTER failover; entering FAULT"
			exit 1
		fi
	fi
	write_role active
	logger -t authway-ha "MASTER ready and healthy"
	;;
BACKUP)
	rm -f /run/authway-ha-fault
	write_role passive
	logger -t authway-ha "transitioned to BACKUP (Warm-Standby Passive)"
	;;
FAULT)
	write_role passive
	if [ -n "${HA_VIP:-}" ] && [ -n "${HA_INTERFACE:-}" ] && [ -r "${HA_DIR}/data/ha-config.json" ]; then
		ha_disabled=no
		if command -v jq >/dev/null 2>&1; then
			if jq -e '.enabled == false' "${HA_DIR}/data/ha-config.json" >/dev/null 2>&1; then
				ha_disabled=yes
			fi
		elif grep -Eq '"enabled"[[:space:]]*:[[:space:]]*false' "${HA_DIR}/data/ha-config.json"; then
			ha_disabled=yes
		fi
		if [ "$ha_disabled" = "yes" ]; then
			ip addr del "${HA_VIP}" dev "${HA_INTERFACE}" 2>/dev/null || true
		fi
	fi
	alert "HA node entered FAULT state (switched role to passive)"
	;;
STOP)
	rm -f /run/authway-ha-fault
	write_role passive
	if [ -n "${HA_VIP:-}" ] && [ -n "${HA_INTERFACE:-}" ]; then
		ip addr del "${HA_VIP}" dev "${HA_INTERFACE}" 2>/dev/null || true
	fi
	logger -t authway-ha "transitioned to STOP (demoted to passive)"
	;;
esac

exit 0
