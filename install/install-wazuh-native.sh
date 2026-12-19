#!/usr/bin/env bash
# =============================================================================
#  install-wazuh-native.sh - install Wazuh 4.14 ALL-IN-ONE (indexer + manager +
#  dashboard) on a fresh Ubuntu 22.04/24.04 VM, using Wazuh's official installer.
#  Parity with the lab: everything lives under the classic /var/ossec layout,
#  so UKCD's native deploy.sh works unchanged.
#
#  Usage: sudo ./install-wazuh-native.sh [4.14.0]
# =============================================================================
set -Eeuo pipefail
export LC_ALL=C
WAZUH_VERSION="${1:-4.14.0}"
WAZUH_SERIES="${WAZUH_VERSION%.*}"   # 4.14

log() { printf '[install-native] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

(( EUID == 0 )) || die "run as root"
[[ -r /etc/os-release ]] || die "no /etc/os-release"
. /etc/os-release
[[ "${ID:-}" == ubuntu ]] || log "WARNING: tested on Ubuntu; detected ID=${ID:-unknown}"

mem_mb="$(awk '/MemTotal/{printf "%d", $2/1024}' /proc/meminfo)"
(( mem_mb >= 3500 )) || die "need >= 4 GB RAM for all-in-one (have ${mem_mb} MB)"

if [[ -x /var/ossec/bin/wazuh-analysisd ]]; then
  log "Wazuh manager already installed at /var/ossec - skipping install"
  exit 0
fi

log "installing prerequisite tools (curl, gnupg)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl gnupg apt-transport-https lsb-release ca-certificates

log "downloading official all-in-one installer ${WAZUH_VERSION}"
cd /root
curl -fsSL -o wazuh-install.sh "https://packages.wazuh.com/${WAZUH_SERIES}/wazuh-install.sh" \
  || die "could not download wazuh-install.sh (check internet/proxy)"
chmod +x wazuh-install.sh

# -a => all-in-one (indexer + manager + dashboard). -i ignores HW checks if any
# minimal VM. Credentials end up in /root/wazuh-install-files.tar.
log "running installer (-a). This takes a while..."
bash wazuh-install.sh -a -i -o || die "wazuh all-in-one install failed - see /var/log/wazuh-install.log"

if [[ -f /root/wazuh-install-files.tar ]]; then
  log "credentials saved to /root/wazuh-install-files.tar (admin + dashboard)"
  log "extract with: tar -xf /root/wazuh-install-files.tar -C /root"
fi

systemctl is-active --quiet wazuh-manager || die "wazuh-manager not active after install"
log "Wazuh ${WAZUH_VERSION} all-in-one installed and running."
log "Dashboard: https://<this-host>/   API: https://<this-host>:55000"
