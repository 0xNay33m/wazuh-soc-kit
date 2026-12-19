#!/usr/bin/env bash
# =============================================================================
#  deploy-ruleset-native.sh - deploy the UKCD ruleset + this kit's custom rules/
#  decoders/lists + the pfSense active-response onto a NATIVE Wazuh manager.
#
#  Strategy (mirrors UKCD's own recommended order, one restart at the end):
#    1. clone the UKCD repo
#    2. merge this kit's custom rules/decoders/lists into the clone
#    3. declare every CDB list (incl. wz_allowlist)   [no restart]
#    4. run the UKCD deploy.sh                          [no restart]
#    5. install the pfSense active-response + config
#    6. validate with wazuh-analysisd -t, restart once
#
#  Env: UKCD_REPO, UKCD_REF, UKCD_CLONE
# =============================================================================
set -Eeuo pipefail
IFS=$'\n\t'
umask 027
export LC_ALL=C

KIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
UKCD_REPO="${UKCD_REPO:-https://github.com/UK-Cyber-Defence/wazuh.git}"
UKCD_REF="${UKCD_REF:-main}"
CLONE="${UKCD_CLONE:-/opt/wazuh-ukcd}"

OSSEC=/var/ossec
ANALYSISD="$OSSEC/bin/wazuh-analysisd"
CONF="$OSSEC/etc/ossec.conf"
SERVICE=wazuh-manager
MARK_BEGIN="<!-- SVM_SOC_KIT_AR BEGIN (managed by wazuh-soc-kit) -->"
MARK_END="<!-- SVM_SOC_KIT_AR END -->"

log(){ printf '%s [ruleset-native] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2; }
die(){ log "ERROR: $*"; exit 1; }
have(){ command -v "$1" >/dev/null 2>&1; }

(( EUID == 0 )) || die "run as root"
[[ -x "$ANALYSISD" ]] || die "Wazuh manager not found at $OSSEC (use the docker path instead)"
have git || die "git required"
have flock || true

# --------------------------------------------------------------- 1. clone ----
if [[ -d "$CLONE/.git" ]]; then
  log "updating existing clone at $CLONE"
  git -C "$CLONE" fetch --depth 1 origin "$UKCD_REF" -q || die "git fetch failed"
  git -C "$CLONE" checkout -q FETCH_HEAD || die "git checkout failed"
else
  log "cloning UKCD ruleset ($UKCD_REF) -> $CLONE"
  install -d -m 0755 "$(dirname "$CLONE")"
  git clone --depth 1 --branch "$UKCD_REF" "$UKCD_REPO" "$CLONE" || die "git clone failed"
fi

# ------------------------------------------------- 2. merge our custom files --
log "merging SOC kit custom ruleset into the clone"
install -d -m 0755 "$CLONE/rules" "$CLONE/decoders" "$CLONE/lists"
cp -f "$KIT_DIR/ruleset/custom/local_rules.xml"        "$CLONE/rules/900000-soc-kit.xml"
cp -f "$KIT_DIR/ruleset/custom/custom_decoders.xml"    "$CLONE/decoders/909000-soc-kit_decoders.xml"
cp -f "$KIT_DIR/ruleset/custom/pfsense_decoders.xml"   "$CLONE/decoders/910000-pfsense_decoders.xml"
cp -f "$KIT_DIR/ruleset/custom/lists/wz_allowlist"     "$CLONE/lists/wz_allowlist"

# ------------------------------------------------------- 3. declare the lists -
log "declaring CDB lists (lists + seed-lists) - no restart yet"
( cd "$CLONE" && ./tools/declare-lists.sh --no-restart lists seed-lists )

# ------------------------------------------------------------ 4. deploy them --
log "running UKCD deploy.sh (no restart); it validates and rolls back on failure"
( cd "$CLONE" && ./deploy.sh --no-restart --allow-dirty )
# Known UKCD file: decoder name contains '-' which the Wazuh API cannot parse,
# breaking the dashboard Decoders page. Disable the decoder AND its dependent rule.
for _bad in /var/ossec/etc/decoders/frigidstealer_decoders.xml /var/ossec/etc/rules/100025-frigidstealer_rules.xml; do
  if [[ -f "$_bad" ]]; then mv -f "$_bad" "$_bad.disabled"; log "disabled $(basename "$_bad") (UKCD API-incompatible)"; fi
done

# ----------------------------------------------- 5. active-response install ---
log "installing pfSense active-response script"
install -o root -g wazuh -m 0750 "$KIT_DIR/active-response/pfsense-block.py" \
        "$OSSEC/active-response/bin/pfsense-block.py"

if ! grep -qF "$MARK_BEGIN" "$CONF"; then
  log "appending active-response config to ossec.conf"
  TMP="$(mktemp)"; INCF="$(mktemp)"
  { printf '    %s\n' "$MARK_BEGIN"
    sed 's/^/    /' "$KIT_DIR/active-response/ossec-active-response.conf"
    printf '    %s\n' "$MARK_END"; } > "$INCF"
  awk -v inc="$INCF" '
    { a[NR]=$0 } /<\/ossec_config>/{ last=NR }
    END{ for(i=1;i<=NR;i++){ if(i==last){ while((getline l < inc)>0) print l; close(inc) } print a[i] } }' \
    "$CONF" > "$TMP"
  [[ -s "$TMP" ]] || die "failed building ossec.conf"
  cp -p "$CONF" "/var/ossec/etc/ossec.conf.bak.soc-kit" || true
  cat "$TMP" > "$CONF"
  rm -f "$TMP" "$INCF"
else
  log "active-response config already present in ossec.conf - leaving it"
fi

# ---- enable pfSense syslog reception (:514) + raw JSON archiving ----
if grep -q '<logall_json>no</logall_json>' "$CONF"; then sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' "$CONF"; fi
if ! grep -q '<connection>syslog</connection>' "$CONF"; then
  _net=$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | head -1 | sed 's#/[0-9]*##' | awk -F. '{print $1"."$2"."$3".0/24"}')
  [ -n "$_net" ] || _net=127.0.0.0/8
  _t=$(mktemp)
  awk -v net="$_net" 'BEGIN{a=0} /<\/ossec_config>/{ if(!a){print "  <remote>"; print "    <connection>syslog</connection>"; print "    <port>514</port>"; print "    <protocol>udp</protocol>"; print "    <allowed-ips>"net"</allowed-ips>"; print "  </remote>"; a=1}} {print}' "$CONF" > "$_t" && cat "$_t" > "$CONF" && rm -f "$_t"
  log "enabled pfSense syslog :514 (allowed $_net) + logall_json"
fi
# --------------------------------------------------------- 6. validate+restart -
log "validating with wazuh-analysisd -t"
rc=0
"$ANALYSISD" -t > /tmp/soc-kit-analysisd.log 2>&1 || rc=$?
if (( rc != 0 )) || grep -Eq 'ERROR|CRITICAL' /tmp/soc-kit-analysisd.log; then
  grep -E 'ERROR|CRITICAL' /tmp/soc-kit-analysisd.log | head -n 30 >&2
  die "configuration test failed (see /tmp/soc-kit-analysisd.log)"
fi

log "restarting $SERVICE"
systemctl restart "$SERVICE"
for _ in $(seq 1 30); do systemctl is-active --quiet "$SERVICE" && { log "$SERVICE active"; break; }; sleep 2; done
systemctl is-active --quiet "$SERVICE" || die "$SERVICE did not come back"

# ---- ship raw archives (pfSense filterlog etc.) to the indexer ----
if [ -f /etc/filebeat/filebeat.yml ]; then
  sed -i '/^[[:space:]]*archives:[[:space:]]*$/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
  systemctl restart filebeat 2>/dev/null || true
  log "enabled filebeat archives shipping (raw logs -> wazuh-archives-*)"
fi
log "ruleset deployed. Next: configure pfSense + run scripts/test-wazuh-soc.sh"
