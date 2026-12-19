#!/usr/bin/env bash
# =============================================================================
#  deploy-wazuh-soc.sh - one command -> full Wazuh SOC (Wazuh + UKCD ruleset +
#  custom attack rules + pfsense auto-block + dashboards).
#
#  Run on a FRESH Ubuntu VM. Idempotent: safe to re-run.
#
#  Usage:
#     sudo ./deploy-wazuh-soc.sh [--mode native|docker] [--install] [--skip-dashboards]
#                                [--with-pfsense-setup | --pfsense-install] [--ukcd-ref main] [--yes]
#
#  --install   also install Wazuh itself (native all-in-one or docker stack)
#  --mode      default: auto-detected (native /var/ossec present -> native;
#              a running wazuh manager container -> docker)
#  --with-pfsense-setup  generate/install the AR SSH key + soc-kit.env overrides,
#              and print the pfSense-side (GUI) steps that finish the auto-block
#  --pfsense-install     alias of --with-pfsense-setup; prints the pfSense helper
#              install commands (curl) + firewall/key steps to run on pfSense
#  --yes       non-interactive
# =============================================================================
set -Eeuo pipefail
IFS=$'\n\t'
umask 027
export LC_ALL=C

readonly KIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly UKCD_REPO="${UKCD_REPO:-https://github.com/UK-Cyber-Defence/wazuh.git}"
readonly LOG_FILE="/var/log/wazuh-soc-kit.log"

MODE="auto"; DO_INSTALL=0; SKIP_DASH=0; ASSUME_YES=0; PFSENSE_SETUP=0; UKCD_REF="${UKCD_REF:-main}"
WORK=""

# Active-response paths (env-overridable; MGR/STACK_DIR also used by docker mode).
AR_KEY="pfsense_ar_key"
MGR="${MGR:-single-node-wazuh.manager}"
STACK_DIR="${STACK_DIR:-/opt/wazuh-soc}"
# ---- auto-detect pfSense (default gateway) and this manager's own network(s) ----
DETECTED_GW="$(ip -o -4 route show default 2>/dev/null | awk '{print $3; exit}')"
[ -n "$DETECTED_GW" ] || DETECTED_GW="192.168.30.1"
DETECTED_SAFE_NETS="$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | sed 's#/.*##' | awk -F. 'NF==4{print $1"."$2"."$3".0/24"}' | sort -u | paste -sd, -)"
[ -n "$DETECTED_SAFE_NETS" ] || DETECTED_SAFE_NETS="127.0.0.0/8"
DETECTED_SAFE_IPS="$DETECTED_GW,127.0.0.1,0.0.0.0"
for _ip in $(hostname -I 2>/dev/null); do DETECTED_SAFE_IPS="$DETECTED_SAFE_IPS,$_ip"; done

log()  { printf '%s [soc-kit] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" | tee -a "$LOG_FILE" >&2; }
die()  { log "ERROR: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

cleanup() { [[ -n "${WORK:-}" && -d "$WORK" ]] && rm -rf -- "$WORK" || true; }
trap cleanup EXIT

while (( $# )); do
  case "$1" in
    --mode)            MODE="${2:?}"; shift 2 ;;
    --install)         DO_INSTALL=1; shift ;;
    --skip-dashboards) SKIP_DASH=1; shift ;;
    --with-pfsense-setup) PFSENSE_SETUP=1; shift ;;
    --pfsense-install)    PFSENSE_SETUP=1; shift ;;
    --yes|-y)          ASSUME_YES=1; shift ;;
    --ukcd-ref)        UKCD_REF="${2:?}"; shift 2 ;;
    -h|--help)         awk 'NR==1{next} /^#/{sub(/^# ?/,"");print;next} {exit}' "$0"; exit 0 ;;
    *)                 die "unknown option: $1" ;;
  esac
done

(( EUID == 0 )) || die "run as root: sudo $0 $*"
install -d -m 0755 "$(dirname "$LOG_FILE")"; touch "$LOG_FILE"
WORK="$(mktemp -d)"

# ---------------------------------------------------------------- detect mode
detect_mode() {
  if [[ "$MODE" != auto ]]; then return; fi
  if [[ -x /var/ossec/bin/wazuh-analysisd ]]; then MODE=native
  elif have docker && docker ps --format '{{.Image}}' 2>/dev/null | grep -q 'wazuh-manager\|wazuh/wazuh'; then MODE=docker
  else MODE=native; fi
  log "auto-detected mode: $MODE"
}

# ---------------------------------------------------------------- install step
do_install() {
  case "$MODE" in
    native)
      log "installing Wazuh 4.14 all-in-one (native)"
      bash "$KIT_DIR/install/install-wazuh-native.sh" || die "native install failed"
      ;;
    docker)
      log "installing Wazuh 4.14 single-node (docker)"
      bash "$KIT_DIR/install/install-wazuh-docker.sh" || die "docker install failed"
      ;;
  esac
}

# ---------------------------------------------------------------- ruleset step
do_ruleset() {
  export UKCD_REPO UKCD_REF WORK
  case "$MODE" in
    native) bash "$KIT_DIR/ruleset/deploy-ruleset-native.sh" ;;
    docker) bash "$KIT_DIR/ruleset/deploy-ruleset-docker.sh" ;;
  esac
}

# ------------------------------------------------------- pfSense AR setup -----
# Generate the Active-Response SSH keypair on the manager, install it where
# active-response/pfsense-block.py reads it, write default overrides to
# soc-kit.env, and print the pfSense-side steps that finish the auto-block.
soc_env_host() {               # read PFSENSE_HOST from a soc-kit.env, if present
  local f="$1"
  [[ -f "$f" ]] || return 1
  sed -n 's/^[[:space:]]*PFSENSE_HOST[[:space:]]*=[[:space:]]*//p' "$f" | tail -n1
}

gen_ar_key() {                 # $1 = private key path
  local k="$1"
  if [[ -f "$k" ]]; then log "AR key already present at $k - leaving it"; return 0; fi
  have ssh-keygen || die "ssh-keygen not found"
  install -d -m 0750 "$(dirname "$k")"
  ssh-keygen -t ed25519 -N '' -C "wazuh-ar@$(hostname -s)" -f "$k" >/dev/null
  log "generated AR keypair: $k"
}

write_soc_env() {              # $1 = path, $2 = pfSense host
  local f="$1" h="$2"
  if [[ -f "$f" ]]; then log "env file already present at $f - leaving it"; return 0; fi
  cat > "$f" <<EOF
# wazuh-soc-kit: Active-Response overrides (read by pfsense-block.py).
# Edit values, then: systemctl restart wazuh-manager
PFSENSE_HOST=$h
PFSENSE_SSH_KEY=/var/ossec/etc/$AR_KEY
PFSENSE_REMOTE_CMD=/usr/local/bin/wazuh_pf_block.php
SAFE_IPS=$DETECTED_SAFE_IPS
SAFE_NETS=$DETECTED_SAFE_NETS
EOF
  log "wrote default overrides to $f"
}

print_pfsense_steps() {        # $1 = public key path, $2 = pfSense host (root@ip)
  local pub="$1" host="$2" keyline
  keyline="$(cat "$pub" 2>/dev/null || echo '<public key missing>')"
  cat >&2 <<EOF

============================ pfSense (one-time) ============================
Manager AR public key (authorize this ON pfSense, as root):
  ${keyline}

1. pfSense GUI > System > Advanced > Admin Access: tick "Enable Secure Shell".
2. Firewall > Aliases > Add:  Name WZ_BLOCK, Type Host(s), IP 198.51.100.254,
   Description "Wazuh auto-block".
3. Firewall > Rules > Floating > Add: Action Block, Interface WAN+LAN,
   Source WZ_BLOCK, Destination any, Log on, "quick"; move it to the top.
   Verify (GUI > Diagnostics > Command Prompt): pfctl -sr | grep -c WZ_BLOCK -> 3
4. Install the helpers ON pfSense: Diagnostics > Command Prompt > Execute Shell
   Command, ONE line per Execute (do not combine commands):
       curl -k -o /usr/local/bin/wazuh_pf_block.php https://raw.githubusercontent.com/0xNay33m/wazuh-soc-kit/main/pfsense/wazuh_pf_block.php
       curl -k -o /root/pf-block.sh                https://raw.githubusercontent.com/0xNay33m/wazuh-soc-kit/main/pfsense/pf-block.sh
       chmod 755 /usr/local/bin/wazuh_pf_block.php
       chmod 700 /root/pf-block.sh
       /root/pf-block.sh list        (expect: 198.51.100.254)
5. Authorize the key (GUI > Diagnostics > Command Prompt, root shell):
       mkdir -p /root/.ssh && chmod 700 /root/.ssh
       printf '%s\n' '${keyline}' >> /root/.ssh/authorized_keys
       chmod 600 /root/.ssh/authorized_keys
   (pfSense denies root SSH password login - use the GUI Command Prompt.)
6. Verify from THIS manager:
       ssh -i /var/ossec/etc/$AR_KEY -o BatchMode=yes ${host} 'pfctl -t WZ_BLOCK -T show'
============================================================================
EOF
}

push_pfsense_helpers() {       # $1 = root@pfSense  $2 = AR private key path
  local host="$1" key="$2" kh=/tmp/pfsense_known_hosts
  local s="-i $key -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$kh -o ConnectTimeout=6"
  if ! ssh $s "$host" true >/dev/null 2>&1; then
    log "helpers: pfSense not reachable with the AR key yet (authorize the pubkey, then re-run). Use the curl steps below."
    return 0
  fi
  if scp -q $s "$KIT_DIR/pfsense/wazuh_pf_block.php" "$host:/usr/local/bin/wazuh_pf_block.php" \
     && scp -q $s "$KIT_DIR/pfsense/pf-block.sh"        "$host:/root/pf-block.sh" \
     && ssh $s "$host" 'chmod 755 /usr/local/bin/wazuh_pf_block.php; chmod 700 /root/pf-block.sh; /root/pf-block.sh list'; then
    log "helpers: installed on pfSense ($host)"
  else
    log "helpers: scp failed; use the curl steps below"
  fi
}

do_pfsense_setup() {
  local host
  case "$MODE" in
    native)
      host="root@$DETECTED_GW"
      gen_ar_key "/var/ossec/etc/$AR_KEY"
      write_soc_env /var/ossec/etc/soc-kit.env "$host"
      chown root:wazuh "/var/ossec/etc/$AR_KEY" /var/ossec/etc/soc-kit.env 2>/dev/null || true
      chmod 0600 "/var/ossec/etc/$AR_KEY"; chmod 0640 /var/ossec/etc/soc-kit.env
      push_pfsense_helpers "$host" "/var/ossec/etc/$AR_KEY"
      print_pfsense_steps "/var/ossec/etc/$AR_KEY.pub" "$host"
      ;;
    docker)
      have docker || die "docker required for --mode docker"
      docker ps --format '{{.Names}}' | grep -qx "$MGR" || die "$MGR not running"
      host="root@$DETECTED_GW"
      gen_ar_key "$STACK_DIR/$AR_KEY"
      write_soc_env "$STACK_DIR/soc-kit.env" "$host"
      docker cp "$STACK_DIR/$AR_KEY"     "$MGR:/var/ossec/etc/$AR_KEY"
      docker cp "$STACK_DIR/soc-kit.env" "$MGR:/var/ossec/etc/soc-kit.env"
      docker exec "$MGR" chown root:wazuh "/var/ossec/etc/$AR_KEY" /var/ossec/etc/soc-kit.env 2>/dev/null || true
      docker exec "$MGR" chmod 0600 "/var/ossec/etc/$AR_KEY"
      docker exec "$MGR" chmod 0640 /var/ossec/etc/soc-kit.env
      push_pfsense_helpers "$host" "$STACK_DIR/$AR_KEY"
      log "NOTE(docker): key/env live inside the container - re-run --with-pfsense-setup after the manager is recreated."
      print_pfsense_steps "$STACK_DIR/$AR_KEY.pub" "$host"
      ;;
  esac
  log "pfSense setup: key/env staged. Complete the GUI steps above, then verify (step 6)."
}

# ------------------------------------------------------------------- main ----
main() {
  log "wazuh-soc-kit starting (kit=$KIT_DIR)"
  detect_mode
  (( DO_INSTALL )) && do_install
  do_ruleset

  (( PFSENSE_SETUP )) && do_pfsense_setup

  if (( ! SKIP_DASH )); then
    log "importing dashboards"
    if [[ -z "${OSD_PASS:-}" ]]; then
      if [[ ! -f /root/wazuh-install-files/wazuh-passwords.txt ]] && [[ -f /root/wazuh-install-files.tar ]]; then
        tar -xf /root/wazuh-install-files.tar -C /root 2>/dev/null || true
      fi
      if [[ -f /root/wazuh-install-files/wazuh-passwords.txt ]]; then
        OSD_PASS="$(awk '/admin/ && /(username|User)/{w=1;next} w && /(password|Password)/{sub(/^[^:]*:[[:space:]]*/,""); gsub(/["\047]/,""); print; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)"
        export OSD_PASS
        [[ -n "$OSD_PASS" ]] && log "auto-loaded dashboard admin password"
      fi
    fi
    bash "$KIT_DIR/dashboards/import-dashboards.sh" || log "dashboard import returned non-zero (check manually)"
  fi

  log "self-test"
  bash "$KIT_DIR/scripts/test-wazuh-soc.sh" || log "self-test reported issues (see above)"

  log "done. mode=$MODE. Re-run any time; changes are applied incrementally."
}
main
