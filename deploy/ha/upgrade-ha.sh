#!/usr/bin/env bash
# Zero-downtime rolling upgrade for Authway Server Active-Passive HA clusters.
#
# Supports two delivery modes so you never need to copy source code or run `docker build` on VPN nodes:
#   1) Registry pull (recommended): pulls a pre-built image (e.g. ghcr.io/<owner>/authway-server:0.5.1)
#      ./deploy/ha/upgrade-ha.sh --nodes "root@192.168.100.108,root@192.168.100.110" \
#          --image ghcr.io/phatdo1819/authway-server:0.5.1
#
#   2) Build once & stream (no registry required, works in air-gapped LANs): builds once locally and
#      streams the compressed image to both nodes via `docker save | gzip | ssh ... docker load`
#      ./deploy/ha/upgrade-ha.sh --nodes "root@192.168.100.108,root@192.168.100.110" --build
#
# Rolling order:
#   1. Auto-detects Active vs Passive node (aborts on split-brain unless --force).
#   2. Upgrades Passive (Standby) node FIRST and verifies container health (auto-rolls back on failure).
#   3. Triggers controlled VIP failover (via keepalived) to the newly upgraded node.
#   4. Upgrades the old Active node (now Standby) and restores keepalived (auto-rolls back on failure).
set -euo pipefail

NODES_RAW=""
IMAGE=""
BUILD_LOCAL=false
BUILD_PLATFORM=""
BUILD_VERSION=""
HA_DIR="/opt/authway-server"
HEALTH_TIMEOUT=90
FAILOVER_TIMEOUT=30
SSH_OPTS_RAW=""
DRY_RUN=false
FORCE=false
FAILBACK=false
USE_SUDO=false
INTERACTIVE_SSH=false

usage() {
  cat <<'EOF'
Usage: upgrade-ha.sh --nodes <nodeA,nodeB> (--image <ref> | --build) [options]

Required:
  --nodes <A,B>          Comma-separated SSH targets for the two HA nodes (e.g. root@10.0.0.10,root@10.0.0.11)
  --image <image:tag>    Pull pre-built image from registry on both nodes (e.g. ghcr.io/owner/authway-server:0.5.1)
  --build                Build image ONCE locally from current repo and stream to both nodes over SSH

Options:
  --dir <path>           Authway install directory on remote nodes (default: /opt/authway-server)
  --platform <os/arch>   Target platform for --build (e.g. linux/amd64 or linux/arm64)
  --version <ver>        Optional VERSION build-arg for --build
  --timeout <sec>        Healthcheck timeout per node in seconds (default: 90)
  --ssh-opt <opts>       Extra SSH options (e.g. "-p 2222 -i ~/.ssh/id_ed25519")
  --failback             After both nodes are upgraded, fail VIP back to the original Active node
  --sudo                 Run remote host commands via sudo (when SSH user is not root)
  --interactive          Allow interactive SSH prompts instead of BatchMode=yes
  --dry-run              Show detected roles and planned upgrade order without making changes
  --force                Proceed even if role detection is ambiguous (upgrades node 2 first, then node 1)
  -h, --help             Show this help
EOF
}

log()  { printf '\033[1;34m[upgrade-ha]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[upgrade-ha]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[upgrade-ha] WARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[upgrade-ha] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --nodes)      NODES_RAW="${2:-}"; shift 2 ;;
    --image)      IMAGE="${2:-}"; shift 2 ;;
    --build)      BUILD_LOCAL=true; shift ;;
    --dir)        HA_DIR="${2:-}"; shift 2 ;;
    --platform)   BUILD_PLATFORM="${2:-}"; shift 2 ;;
    --version)    BUILD_VERSION="${2:-}"; shift 2 ;;
    --timeout)    HEALTH_TIMEOUT="${2:-90}"; shift 2 ;;
    --ssh-opt)    SSH_OPTS_RAW="${2:-}"; shift 2 ;;
    --failback)   FAILBACK=true; shift ;;
    --sudo)       USE_SUDO=true; shift ;;
    --interactive) INTERACTIVE_SSH=true; shift ;;
    --dry-run)    DRY_RUN=true; shift ;;
    --force)      FORCE=true; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            die "Unknown option: $1 (use --help)" ;;
  esac
done

[ -n "$NODES_RAW" ] || { usage >&2; die "--nodes is required"; }
if [ "$BUILD_LOCAL" = true ] && [ -n "$IMAGE" ]; then
  die "Use either --image or --build, not both"
fi
if [ "$BUILD_LOCAL" = false ] && [ -z "$IMAGE" ]; then
  die "Specify either --image <ref> or --build"
fi

IFS=',' read -r NODE_A NODE_B EXTRA_NODE <<< "$NODES_RAW"
[ -n "${NODE_A:-}" ] && [ -n "${NODE_B:-}" ] && [ -z "${EXTRA_NODE:-}" ] || \
  die "--nodes must contain exactly two comma-separated SSH targets (e.g. root@10.0.0.10,root@10.0.0.11)"

# Reject control characters in values that will be written to remote .env
if [ -n "$IMAGE" ] && [ "$(printf '%s' "$IMAGE" | LC_ALL=C tr -d '[:cntrl:]')" != "$IMAGE" ]; then
  die "--image contains invalid control characters"
fi

SSH_OPTS=(-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
if [ "$INTERACTIVE_SSH" = false ]; then
  SSH_OPTS=(-o BatchMode=yes "${SSH_OPTS[@]}")
fi
if [ -n "$SSH_OPTS_RAW" ]; then
  # shellcheck disable=SC2206
  SSH_OPTS+=($SSH_OPTS_RAW)
fi

rsh() {
  local node="$1"
  shift
  if [ "$USE_SUDO" = true ]; then
    if [ "$INTERACTIVE_SSH" = true ]; then
      ssh -t "${SSH_OPTS[@]}" "$node" "sudo sh -c $(printf '%q' "$*")"
    else
      ssh "${SSH_OPTS[@]}" "$node" "sudo -n sh -c $(printf '%q' "$*")"
    fi
  else
    ssh "${SSH_OPTS[@]}" "$node" "$@"
  fi
}

# Build once locally if --build mode is selected
STREAM_IMAGE_TAG="authway-server:latest"
STREAM_ARCHIVE=""
cleanup() {
  if [ -n "$STREAM_ARCHIVE" ] && [ -f "$STREAM_ARCHIVE" ]; then
    rm -f "$STREAM_ARCHIVE"
  fi
}
trap cleanup EXIT

if [ "$BUILD_LOCAL" = true ]; then
  SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd -P)
  [ -f "$REPO_ROOT/Dockerfile" ] || die "Dockerfile not found at $REPO_ROOT"
  IMAGE="$STREAM_IMAGE_TAG"
  if [ "$DRY_RUN" = false ]; then
    log "Building $IMAGE once locally from $REPO_ROOT ..."
    build_args=()
    [ -n "$BUILD_PLATFORM" ] && build_args+=(--platform "$BUILD_PLATFORM")
    [ -n "$BUILD_VERSION" ] && build_args+=(--build-arg "VERSION=$BUILD_VERSION")
    docker build "${build_args[@]}" -t "$IMAGE" "$REPO_ROOT"
    STREAM_ARCHIVE=$(mktemp /tmp/authway-ha-image.XXXXXX.tar.gz)
    log "Exporting compressed image archive ($STREAM_ARCHIVE) ..."
    docker save "$IMAGE" | gzip -1 > "$STREAM_ARCHIVE"
    ok "Built and compressed image ($(du -h "$STREAM_ARCHIVE" | awk '{print $1}'))"
  else
    log "[dry-run] Would build $IMAGE locally and stream to both nodes"
  fi
fi

# Inspect node state (role, current image ID, keepalived status)
detect_role() {
  local node="$1"
  rsh "$node" "tr -d '[:space:]' < '${HA_DIR}/data/ha-role' 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo unknown"
}

get_current_image_id() {
  local node="$1"
  rsh "$node" "docker inspect -f '{{.Image}}' authway-server 2>/dev/null || true"
}

get_current_env_image() {
  local node="$1"
  rsh "$node" "sed -n 's/^AUTHWAY_IMAGE=//p' '${HA_DIR}/.env' 2>/dev/null | tail -1 || true"
}

has_keepalived() {
  local node="$1"
  rsh "$node" "systemctl is-active --quiet keepalived 2>/dev/null && echo yes || echo no"
}

log "Checking SSH connectivity and HA roles on $NODE_A and $NODE_B ..."
ROLE_A=$(detect_role "$NODE_A")
ROLE_B=$(detect_role "$NODE_B")
KA_A=$(has_keepalived "$NODE_A")
KA_B=$(has_keepalived "$NODE_B")

log "  $NODE_A: role=${ROLE_A} keepalived=${KA_A}"
log "  $NODE_B: role=${ROLE_B} keepalived=${KA_B}"

ACTIVE_NODE=""
PASSIVE_NODE=""
if [ "$ROLE_A" = "active" ] && [ "$ROLE_B" != "active" ]; then
  ACTIVE_NODE="$NODE_A"
  PASSIVE_NODE="$NODE_B"
elif [ "$ROLE_B" = "active" ] && [ "$ROLE_A" != "active" ]; then
  ACTIVE_NODE="$NODE_B"
  PASSIVE_NODE="$NODE_A"
elif [ "$ROLE_A" = "active" ] && [ "$ROLE_B" = "active" ]; then
  if [ "$FORCE" = true ]; then
    warn "Both nodes report Active (split-brain), continuing due to --force"
    ACTIVE_NODE="$NODE_A"
    PASSIVE_NODE="$NODE_B"
  else
    die "Split-brain detected: both $NODE_A and $NODE_B report active. Resolve before upgrading (or pass --force)."
  fi
else
  if [ "$FORCE" = true ]; then
    warn "Neither node reports active ($ROLE_A / $ROLE_B); upgrading $NODE_B first then $NODE_A due to --force"
    ACTIVE_NODE="$NODE_A"
    PASSIVE_NODE="$NODE_B"
  else
    die "Could not determine Active vs Passive node ($NODE_A=$ROLE_A, $NODE_B=$ROLE_B). Ensure HA is running or pass --force."
  fi
fi

log "Planned rolling order: PASSIVE ($PASSIVE_NODE) first -> failover -> ACTIVE ($ACTIVE_NODE) second"
if [ "$DRY_RUN" = true ]; then
  ok "[dry-run] Pre-flight checks passed. No changes were made."
  exit 0
fi

set_remote_env_image() {
  local node="$1"
  local img="$2"
  rsh "$node" "HA_DIR='$HA_DIR' NEW_IMG='$img' sh -eu -c '
    ENV_FILE=\"\${HA_DIR}/.env\"
    touch \"\$ENV_FILE\"
    chmod 600 \"\$ENV_FILE\"
    TMP=\"\${ENV_FILE}.new\"
    grep -v \"^AUTHWAY_IMAGE=\" \"\$ENV_FILE\" > \"\$TMP\" || true
    if [ -n \"\$NEW_IMG\" ]; then
      printf \"AUTHWAY_IMAGE=%s\n\" \"\$NEW_IMG\" >> \"\$TMP\"
    fi
    chmod 600 \"\$TMP\"
    mv -f \"\$TMP\" \"\$ENV_FILE\"
  '"
}

get_remote_compose_flags() {
  local node="$1"
  rsh "$node" "HA_DIR='$HA_DIR' sh -eu -c '
    if grep -Eq \"^COMPOSE_FILE=\" \"\${HA_DIR}/.env\" 2>/dev/null; then
      exit 0
    fi
    cf=\$(docker inspect -f \"{{index .Config.Labels \\\"com.docker.compose.project.config_files\\\"}}\" authway-server 2>/dev/null || true)
    if [ -n \"\$cf\" ]; then
      old_ifs=\$IFS; IFS=\",\"; set -- \$cf; IFS=\$old_ifs
      for f in \"\$@\"; do
        [ -f \"\$f\" ] && printf -- \"-f %s \" \"\$f\"
      done
    fi
  '"
}

deliver_image() {
  local node="$1"
  if [ "$BUILD_LOCAL" = true ]; then
    log "Streaming image to $node ..."
    # Retag existing authway-server:latest as rollback tag before loading new image over it
    rsh "$node" "docker image inspect authway-server:latest >/dev/null 2>&1 && docker tag authway-server:latest authway-server:rollback-prev || true"
    if [ "$USE_SUDO" = true ]; then
      ssh "${SSH_OPTS[@]}" "$node" "gunzip | sudo -n docker load" < "$STREAM_ARCHIVE"
    else
      ssh "${SSH_OPTS[@]}" "$node" "gunzip | docker load" < "$STREAM_ARCHIVE"
    fi
  else
    log "Pulling $IMAGE on $node ..."
    rsh "$node" "docker pull '$IMAGE'"
  fi
}

wait_healthy() {
  local node="$1"
  local deadline=$(( $(date +%s) + HEALTH_TIMEOUT ))
  log "Waiting for authway-server on $node to become healthy (timeout ${HEALTH_TIMEOUT}s) ..."
  while [ "$(date +%s)" -lt "$deadline" ]; do
    local st
    st=$(rsh "$node" "docker inspect -f '{{.State.Health.Status}}' authway-server 2>/dev/null || echo missing")
    if [ "$st" = "healthy" ]; then
      if rsh "$node" "docker exec authway-server /usr/local/bin/authway-server healthcheck >/dev/null 2>&1"; then
        ok "$node is healthy"
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

rollback_node() {
  local node="$1"
  local prev_env_img="$2"
  local compose_flags="$3"
  warn "Rolling back $node to previous image ..."
  if [ "$BUILD_LOCAL" = true ]; then
    rsh "$node" "docker image inspect authway-server:rollback-prev >/dev/null 2>&1 && docker tag authway-server:rollback-prev authway-server:latest || true"
  fi
  set_remote_env_image "$node" "$prev_env_img"
  rsh "$node" "cd '$HA_DIR' && docker compose ${compose_flags} up -d --no-build --force-recreate" || true
}

upgrade_single_node() {
  local node="$1"
  local prev_env_img
  local compose_flags
  prev_env_img=$(get_current_env_image "$node")
  compose_flags=$(get_remote_compose_flags "$node")

  deliver_image "$node"
  if [ "$BUILD_LOCAL" = false ]; then
    set_remote_env_image "$node" "$IMAGE"
  else
    set_remote_env_image "$node" "authway-server:latest"
  fi

  log "Recreating containers on $node ..."
  rsh "$node" "cd '$HA_DIR' && docker compose ${compose_flags} up -d --no-build"

  if ! wait_healthy "$node"; then
    rollback_node "$node" "$prev_env_img" "$compose_flags"
    die "Node $node failed healthcheck after upgrade; rolled back to previous image."
  fi
}

# --- Phase 1: Upgrade Passive (Standby) node FIRST ---
log "=== Phase 1/3: Upgrading Passive node ($PASSIVE_NODE) ==="
upgrade_single_node "$PASSIVE_NODE"

# --- Phase 2: Controlled Failover to Upgraded Passive ---
ACTIVE_HAS_KA=$(has_keepalived "$ACTIVE_NODE")
PASSIVE_HAS_KA=$(has_keepalived "$PASSIVE_NODE")

if [ "$ACTIVE_HAS_KA" = "yes" ] && [ "$PASSIVE_HAS_KA" = "yes" ]; then
  log "=== Phase 2/3: Controlled VIP failover ($ACTIVE_NODE -> $PASSIVE_NODE) ==="
  # Give Active one brief sync cycle to make sure the upgraded Passive has latest state
  sleep 3
  rsh "$ACTIVE_NODE" "systemctl stop keepalived"
  deadline=$(( $(date +%s) + FAILOVER_TIMEOUT ))
  promoted=false
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ "$(detect_role "$PASSIVE_NODE")" = "active" ]; then
      promoted=true
      break
    fi
    sleep 1
  done
  if [ "$promoted" != true ]; then
    warn "$PASSIVE_NODE did not become Active within ${FAILOVER_TIMEOUT}s; restarting keepalived on $ACTIVE_NODE and aborting"
    rsh "$ACTIVE_NODE" "systemctl start keepalived" || true
    die "Failover to $PASSIVE_NODE timed out; $ACTIVE_NODE was left untouched."
  fi
  ok "$PASSIVE_NODE is now Active (VIP migrated)"
else
  log "=== Phase 2/3: Keepalived not active on both nodes; proceeding directly to $ACTIVE_NODE ==="
fi

# --- Phase 3: Upgrade Old Active (now Standby) ---
log "=== Phase 3/3: Upgrading former Active node ($ACTIVE_NODE) ==="
upgrade_single_node "$ACTIVE_NODE"

if [ "$ACTIVE_HAS_KA" = "yes" ] && [ "$PASSIVE_HAS_KA" = "yes" ]; then
  log "Restarting keepalived on $ACTIVE_NODE (rejoins as Standby via nopreempt) ..."
  rsh "$ACTIVE_NODE" "systemctl start keepalived"
  if [ "$FAILBACK" = true ]; then
    log "Waiting 5s for sync, then failing VIP back to $ACTIVE_NODE (--failback) ..."
    sleep 5
    rsh "$PASSIVE_NODE" "systemctl restart keepalived"
  fi
fi

FINAL_A=$(detect_role "$NODE_A")
FINAL_B=$(detect_role "$NODE_B")
ok "Rolling upgrade complete! Current roles: $NODE_A=${FINAL_A}, $NODE_B=${FINAL_B}"
