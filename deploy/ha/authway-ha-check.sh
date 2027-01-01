#!/bin/sh
# Keepalived vrrp_script check for Authway Server Warm-Standby HA.
# Exits 0 only when authway-server (and authway-host-routes if enabled) is healthy.
set -eu

ENV_FILE="${HA_ENV:-/opt/authway-server/ha.env}"
HA_DIR="${HA_DIR:-/opt/authway-server}"
if [ -r "$ENV_FILE" ]; then
	# shellcheck disable=SC1090
	. "$ENV_FILE"
fi

# Prevent rapid MASTER flapping after a failed promotion, but auto-clear the fault latch
# once a 30s cooldown passes AND the containers are healthy again (no permanent FAULT deadlock).
FAULT_FILE=/run/authway-ha-fault
FAULT_COOLDOWN=30
if [ -f "$FAULT_FILE" ]; then
	now=$(date +%s)
	mtime=$(stat -c %Y "$FAULT_FILE" 2>/dev/null || echo "$now")
	if [ $((now - mtime)) -lt "$FAULT_COOLDOWN" ]; then
		exit 1
	fi
fi

if [ -r "${HA_DIR}/data/ha-config.json" ]; then
	if command -v jq >/dev/null 2>&1; then
		if jq -e '.enabled == false' "${HA_DIR}/data/ha-config.json" >/dev/null 2>&1; then
			exit 1
		fi
	elif grep -Eq '"enabled"[[:space:]]*:[[:space:]]*false' "${HA_DIR}/data/ha-config.json"; then
		exit 1
	fi
fi

status=$(docker inspect -f '{{.State.Health.Status}}' authway-server 2>/dev/null || true)
[ "$status" = "healthy" ] || exit 1

docker exec authway-server /usr/local/bin/authway-server healthcheck >/dev/null 2>&1 || exit 1

if docker inspect authway-host-routes >/dev/null 2>&1; then
	hr_status=$(docker inspect -f '{{.State.Health.Status}}' authway-host-routes 2>/dev/null || true)
	[ "$hr_status" = "healthy" ] || exit 1
	docker exec authway-host-routes /usr/local/bin/authway-server host-routes -health >/dev/null 2>&1 || exit 1
fi

rm -f "$FAULT_FILE"
exit 0
