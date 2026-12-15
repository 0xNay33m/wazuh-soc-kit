#!/usr/bin/env bash
# =============================================================================
#  install-wazuh-docker.sh - Wazuh 4.14 SINGLE-NODE via docker, PINNED to 4.14
#  (upstream `main` is now 5.1.0 with a different layout - we stay on 4.14 so
#  the UKCD 4.14 ruleset and deploy.sh remain compatible).
#
#  Creates ~/wazuh-soc with the stack + host-mounted ruleset dirs so the ruleset
#  is persistent and editable from the host.
#
#  Usage: sudo ./install-wazuh-docker.sh [4.14.0]
# =============================================================================
set -Eeuo pipefail
export LC_ALL=C
WAZUH_VERSION="${1:-4.14.0}"
STACK_DIR="${STACK_DIR:-/opt/wazuh-soc}"
BASE="https://github.com/wazuh/wazuh-docker.git"
TAG="v${WAZUH_VERSION}"

log() { printf '[install-docker] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
have(){ command -v "$1" >/dev/null 2>&1; }

(( EUID == 0 )) || die "run as root"
have docker || die "docker not installed (apt-get install docker.io docker-compose-plugin)"
docker compose version >/dev/null 2>&1 || have docker-compose || die "need 'docker compose' plugin"
have git || { export DEBIAN_FRONTEND=noninteractive; apt-get update -y && apt-get install -y git; }

if docker ps --format '{{.Names}}' | grep -q 'single-node-wazuh.manager'; then
  log "single-node wazuh.manager already running - skipping install"
  exit 0
fi

install -d -m 0755 "$STACK_DIR"
cd "$STACK_DIR"

if [[ ! -d wazuh-docker ]]; then
  log "cloning wazuh-docker @ ${TAG}"
  git clone --depth 1 --branch "$TAG" "$BASE" wazuh-docker \
    || die "clone failed for tag ${TAG} (verify the tag exists)"
fi

cd wazuh-docker/single-node

# --- heap env (avoid OOM on small VMs) ---
MEM_GB="$(awk '/MemTotal/{printf "%d", $2/1024/1024}' /proc/meminfo)"
HEAP="${INDEXER_HEAP_SIZE:-1g}"; (( MEM_GB >= 8 )) && HEAP="${INDEXER_HEAP_SIZE:-2g}"
[[ -f .env ]] || printf 'INDEXER_HEAP_SIZE=%s\n' "$HEAP" > .env
log "indexer heap: $HEAP"

log "generating indexer/dashboard certificates"
docker compose -f generate-indexer-certs.yml run --rm generator

log "starting stack"
docker compose up -d

log "waiting for wazuh.manager to be up"
for _ in $(seq 1 60); do
  docker exec single-node-wazuh.manager /var/ossec/bin/wazuh-control status >/dev/null 2>&1 && break
  sleep 5
done

# --- host-mounted ruleset so the ruleset is persistent & host-editable ---
RS="${STACK_DIR}/ruleset"
install -d -m 0755 "$RS"/{rules,decoders,lists}
if [[ ! -f "${RS}/ossec.conf" ]]; then
  log "seeding ruleset/ossec.conf from the container"
  docker cp single-node-wazuh.manager:/var/ossec/etc/ossec.conf "${RS}/ossec.conf"
fi

cat > docker-compose.override.yml <<'YML'
# Managed by wazuh-soc-kit: bind-mount the host ruleset into the manager so the
# UKCD ruleset + our custom rules survive container recreation.
services:
  wazuh.manager:
    volumes:
      - ../../ruleset/ossec.conf:/var/ossec/etc/ossec.conf
      - ../../ruleset/rules:/var/ossec/etc/rules
      - ../../ruleset/decoders:/var/ossec/etc/decoders
      - ../../ruleset/lists:/var/ossec/etc/lists
YML

log "recreating manager with host-mounted ruleset"
docker compose up -d

log "Wazuh ${WAZUH_VERSION} single-node up. Dir: $STACK_DIR/wazuh-docker/single-node"
log "Dashboard https://<host>/  (creds: config/credentials/*.env)"
log "Put your rules in ${RS}/rules (the native deploy scripts are NOT used for docker)."
