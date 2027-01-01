#!/usr/bin/env bash
# Host-side zero-downtime updater for Authway Server Warm-Standby HA.
# Triggered by authway-ha-updater.path whenever <HA_DIR>/data/upgrade-request.json appears.
# Runs on the host so the authway-server container never needs docker.sock or host privileges.
# Security: only pulls from the host-configured HA_UPGRADE_REPO with a strictly validated tag.
set -euo pipefail

ENV_FILE="${HA_ENV:-/opt/authway-server/ha.env}"
HA_DIR="${HA_DIR:-/opt/authway-server}"
HA_UPGRADE_REPO="${HA_UPGRADE_REPO:-ghcr.io/phatdo1819/authway-server}"
HA_UPGRADE_TIMEOUT="${HA_UPGRADE_TIMEOUT:-90}"
HA_UPGRADE_ALLOW_LOCAL="${HA_UPGRADE_ALLOW_LOCAL:-false}"

if [ -r "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

# Capture active compose files before recreating so compose.secrets.yaml / host-routes are never dropped
# even if COMPOSE_FILE wasn't persisted in .env.
COMPOSE_ARGS=()
if ! grep -Eq '^COMPOSE_FILE=' "${HA_DIR}/.env" 2>/dev/null; then
  cf=$(docker inspect authway-server --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' 2>/dev/null || true)
  if [ -n "$cf" ]; then
    IFS=',' read -ra _cf_list <<< "$cf"
    for _cf in "${_cf_list[@]}"; do
      [ -f "$_cf" ] && COMPOSE_ARGS+=(-f "$_cf")
    done
  fi
fi

compose_run() {
  if [ "${#COMPOSE_ARGS[@]}" -gt 0 ]; then
    docker compose "${COMPOSE_ARGS[@]}" "$@"
  else
    docker compose "$@"
  fi
}

DATA_DIR="${HA_DIR}/data"
REQ_FILE="${DATA_DIR}/upgrade-request.json"
PROC_FILE="${DATA_DIR}/.upgrade-request.processing"
STATUS_FILE="${DATA_DIR}/upgrade-status.json"

log() {
  logger -t authway-ha-updater "$1" 2>/dev/null || true
  printf '[authway-ha-updater] %s\n' "$1"
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/ /g' | tr '\r\n' '  '
}

write_status() {
  local id="$1" phase="$2" tag="$3" image="$4" started="$5" msg="$6" err="$7"
  local now
  now=$(date +%s)
  local tmp="${STATUS_FILE}.tmp.$$"
  printf '{"id":"%s","phase":"%s","tag":"%s","image":"%s","started_at":%s,"updated_at":%s,"message":"%s","error":"%s"}\n' \
    "$(json_escape "$id")" \
    "$(json_escape "$phase")" \
    "$(json_escape "$tag")" \
    "$(json_escape "$image")" \
    "$started" \
    "$now" \
    "$(json_escape "$msg")" \
    "$(json_escape "$err")" > "$tmp"
  chmod 644 "$tmp"
  mv -f "$tmp" "$STATUS_FILE"
}

set_env_image() {
  local new_img="$1"
  local env_path="${HA_DIR}/.env"
  touch "$env_path"
  chmod 600 "$env_path"
  local tmp="${env_path}.new.$$"
  grep -v '^AUTHWAY_IMAGE=' "$env_path" > "$tmp" || true
  if [ -n "$new_img" ]; then
    printf 'AUTHWAY_IMAGE=%s\n' "$new_img" >> "$tmp"
  fi
  chmod 600 "$tmp"
  mv -f "$tmp" "$env_path"
}

# Atomically claim the request file so systemd.path does not re-trigger in a loop.
[ -f "$REQ_FILE" ] || exit 0
mv -f "$REQ_FILE" "$PROC_FILE"
trap 'rm -f "$PROC_FILE"' EXIT

STARTED_AT=$(date +%s)

# Validate host-configured repo name (supports optional registry :port, prevents option/shell injection).
if [ "${#HA_UPGRADE_REPO}" -gt 200 ] || ! printf '%s' "$HA_UPGRADE_REPO" | grep -Eq '^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?(/[a-z0-9._-]+)+$'; then
  log "ERROR: invalid HA_UPGRADE_REPO=$HA_UPGRADE_REPO"
  write_status "" "failed" "" "" "$STARTED_AT" "Invalid host upgrade repository configuration." "invalid HA_UPGRADE_REPO"
  exit 1
fi

REQ_ID=""
REQ_TAG=""
FAILOVER_FIRST="false"
if command -v jq >/dev/null 2>&1; then
  REQ_ID=$(jq -r '.id // ""' "$PROC_FILE" 2>/dev/null || true)
  REQ_TAG=$(jq -r '.tag // ""' "$PROC_FILE" 2>/dev/null || true)
  FAILOVER_FIRST=$(jq -r 'if .failover_first == true then "true" else "false" end' "$PROC_FILE" 2>/dev/null || echo "false")
elif command -v python3 >/dev/null 2>&1; then
  REQ_ID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("id",""))' "$PROC_FILE" 2>/dev/null || true)
  REQ_TAG=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("tag",""))' "$PROC_FILE" 2>/dev/null || true)
  FAILOVER_FIRST=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("failover_first") is True else "false")' "$PROC_FILE" 2>/dev/null || echo "false")
else
  log "ERROR: jq or python3 is required to parse upgrade-request.json"
  write_status "" "failed" "" "" "$STARTED_AT" "Host updater requires jq or python3." "missing jq/python3"
  exit 1
fi

if ! printf '%s' "$REQ_ID" | grep -Eq '^[A-Za-z0-9_-]{8,64}$'; then
  log "ERROR: rejected upgrade request with invalid id"
  write_status "" "failed" "$REQ_TAG" "" "$STARTED_AT" "Rejected invalid upgrade request ID." "invalid request id"
  exit 1
fi
if ! printf '%s' "$REQ_TAG" | grep -Eq '^(v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?|latest)$'; then
  log "ERROR: rejected upgrade request with invalid tag: $REQ_TAG"
  write_status "$REQ_ID" "failed" "$REQ_TAG" "" "$STARTED_AT" "Rejected invalid image tag." "invalid tag"
  exit 1
fi

# GHCR image tags from image.yml omit leading "v" (e.g. v0.5.1 -> 0.5.1)
IMAGE_TAG="${REQ_TAG#v}"
TARGET_IMAGE="${HA_UPGRADE_REPO}:${IMAGE_TAG}"
PREV_ENV_IMAGE=$(sed -n 's/^AUTHWAY_IMAGE=//p' "${HA_DIR}/.env" 2>/dev/null | tail -1 || true)
KA_WAS_ACTIVE=no
if systemctl is-active --quiet keepalived 2>/dev/null; then
  KA_WAS_ACTIVE=yes
fi

log "Starting upgrade id=${REQ_ID} image=${TARGET_IMAGE} failover_first=${FAILOVER_FIRST}"
if [ "$HA_UPGRADE_ALLOW_LOCAL" = "true" ] && docker image inspect "$TARGET_IMAGE" >/dev/null 2>&1; then
  log "Using pre-loaded local image ${TARGET_IMAGE} (HA_UPGRADE_ALLOW_LOCAL=true)"
  write_status "$REQ_ID" "pulling" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Using pre-loaded local image ${TARGET_IMAGE}..." ""
else
  write_status "$REQ_ID" "pulling" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Pulling ${TARGET_IMAGE}..." ""
  if ! docker pull "$TARGET_IMAGE" >/dev/null 2>&1; then
    log "ERROR: docker pull failed for ${TARGET_IMAGE}"
    write_status "$REQ_ID" "failed" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Failed to pull image." "docker pull ${TARGET_IMAGE} failed"
    exit 1
  fi
fi

KA_STOPPED=no
if [ "$FAILOVER_FIRST" = "true" ] && [ "$KA_WAS_ACTIVE" = "yes" ]; then
  log "Stopping keepalived to fail VIP over cleanly before container restart"
  write_status "$REQ_ID" "failing_over" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Migrating Virtual IP to upgraded Standby node..." ""
  systemctl stop keepalived || true
  KA_STOPPED=yes
  sleep 4
fi

log "Updating ${HA_DIR}/.env and recreating containers with ${TARGET_IMAGE}"
write_status "$REQ_ID" "restarting" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Recreating authway-server container..." ""
set_env_image "$TARGET_IMAGE"

cd "$HA_DIR"
if ! compose_run up -d --no-build >/dev/null 2>&1; then
  log "ERROR: docker compose up failed; rolling back"
  set_env_image "$PREV_ENV_IMAGE"
  compose_run up -d --no-build >/dev/null 2>&1 || true
  if [ "$KA_STOPPED" = "yes" ]; then
    systemctl start keepalived || true
  fi
  write_status "$REQ_ID" "rolled_back" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Container recreation failed; rolled back to previous image." "docker compose up failed"
  exit 1
fi

write_status "$REQ_ID" "verifying" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Waiting for authway-server healthcheck..." ""
DEADLINE=$(( $(date +%s) + HA_UPGRADE_TIMEOUT ))
HEALTHY=no
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  st=$(docker inspect -f '{{.State.Health.Status}}' authway-server 2>/dev/null || echo "missing")
  if [ "$st" = "healthy" ]; then
    if docker exec authway-server /usr/local/bin/authway-server healthcheck >/dev/null 2>&1; then
      HEALTHY=yes
      break
    fi
  fi
  sleep 2
done

if [ "$HEALTHY" != "yes" ]; then
  log "ERROR: healthcheck timed out after ${HA_UPGRADE_TIMEOUT}s; rolling back"
  set_env_image "$PREV_ENV_IMAGE"
  compose_run up -d --no-build --force-recreate >/dev/null 2>&1 || true
  if [ "$KA_STOPPED" = "yes" ]; then
    systemctl start keepalived || true
  fi
  write_status "$REQ_ID" "rolled_back" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "New container failed healthcheck; rolled back to previous image." "healthcheck timeout"
  exit 1
fi

if [ "$KA_STOPPED" = "yes" ]; then
  log "Restarting keepalived (rejoins as Standby via nopreempt)"
  systemctl start keepalived || true
fi

log "Upgrade completed successfully (${TARGET_IMAGE})"
write_status "$REQ_ID" "completed" "$REQ_TAG" "$TARGET_IMAGE" "$STARTED_AT" "Upgraded to ${TARGET_IMAGE} and verified healthy." ""
exit 0
