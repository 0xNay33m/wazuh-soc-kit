#!/usr/bin/env bash
# =============================================================================
#  deploy-ruleset-docker.sh - same outcome as the native script, for the docker
#  single-node stack created by install/install-wazuh-docker.sh.
#
#  Because docker has no systemd, we (a) write rules/decoders/lists into the
#  host-mounted ruleset dir, (b) declare CDB lists directly in the mounted
#  ossec.conf, (c) docker cp the AR script + restart via wazuh-control.
#
#  Env: UKCD_REPO, UKCD_REF, STACK_DIR
# =============================================================================
set -Eeuo pipefail
IFS=$'\n\t'
umask 027
export LC_ALL=C

KIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
UKCD_REPO="${UKCD_REPO:-https://github.com/UK-Cyber-Defence/wazuh.git}"
UKCD_REF="${UKCD_REF:-main}"
STACK_DIR="${STACK_DIR:-/opt/wazuh-soc}"
RS="$STACK_DIR/ruleset"
MGR="single-node-wazuh.manager"
CONF="$RS/ossec.conf"

log(){ printf '%s [ruleset-docker] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2; }
die(){ log "ERROR: $*"; exit 1; }
have(){ command -v "$1" >/dev/null 2>&1; }

(( EUID == 0 )) || die "run as root"
have docker || die "docker required"
docker ps --format '{{.Names}}' | grep -qx "$MGR" || die "$MGR container not running (run install-wazuh-docker.sh)"
[[ -f "$CONF" ]] || die "$CONF missing (stack not initialised)"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

# --------------------------------------------------------------- 1. clone ----
if [[ -d "$STACK_DIR/ukcd/.git" ]]; then
  git -C "$STACK_DIR/ukcd" fetch --depth 1 origin "$UKCD_REF" -q && git -C "$STACK_DIR/ukcd" checkout -q FETCH_HEAD
else
  git clone --depth 1 --branch "$UKCD_REF" "$UKCD_REPO" "$STACK_DIR/ukcd"
fi
CLONE="$STACK_DIR/ukcd"

# ----------------------------------------- 2. publish ruleset into host dirs --
log "copying UKCD rules/decoders/lists into $RS"
install -d -m 0755 "$RS/rules" "$RS/decoders" "$RS/lists"
cp -f "$CLONE"/rules/*.xml      "$RS/rules/"      2>/dev/null || true
cp -f "$CLONE"/decoders/*.xml   "$RS/decoders/"   2>/dev/null || true
cp -fn "$CLONE"/lists/*         "$RS/lists/"      2>/dev/null || true
cp -fn "$CLONE"/seed-lists/*    "$RS/lists/"      2>/dev/null || true

# our custom files
cp -f "$KIT_DIR/ruleset/custom/local_rules.xml"     "$RS/rules/900000-soc-kit.xml"
cp -f "$KIT_DIR/ruleset/custom/custom_decoders.xml" "$RS/decoders/909000-soc-kit_decoders.xml"
cp -f "$KIT_DIR/ruleset/custom/pfsense_decoders.xml" "$RS/decoders/910000-pfsense_decoders.xml"
cp -f "$KIT_DIR/ruleset/custom/lists/wz_allowlist"  "$RS/lists/wz_allowlist"

# ------------------------------------------------------- 3. declare lists -----
# Known UKCD file: decoder name contains '-' which the Wazuh API cannot parse,
# breaking the dashboard Decoders page. Disable the decoder AND its dependent rule.
for _bad in "$RS/decoders/frigidstealer_decoders.xml" "$RS/rules/100025-frigidstealer_rules.xml"; do
  if [[ -f "$_bad" ]]; then mv -f "$_bad" "$_bad.disabled"; fi
done

log "declaring CDB lists in mounted ossec.conf"
grep -q '</ruleset>' "$CONF" || die "no <ruleset> block in $CONF"
REF="$WORK/ref"; DECL="$WORK/decl"; MISS="$WORK/miss"
grep -rhoE '<list[[:space:]][^>]*>[^<]+</list>' "$RS/rules" 2>/dev/null \
  | sed -E 's#.*>[[:space:]]*([^<[:space:]]+)[[:space:]]*</list>#\1#' | sort -u > "$REF"
sed -n 's#^[[:space:]]*<list>[[:space:]]*\([^<[:space:]]*\)[[:space:]]*</list>.*#\1#p' "$CONF" | sort -u > "$DECL"
comm -23 "$REF" "$DECL" > "$MISS"
if [[ -s "$MISS" ]]; then
  NEW="$WORK/conf.new"
  awk -v miss="$MISS" '
    !done && /^[[:space:]]*<\/ruleset>/{ while((getline l < miss)>0) print "    <list>" l "</list>"; done=1 }
    { print }' "$CONF" > "$NEW"
  [[ -s "$NEW" ]] || die "failed rebuilding ossec.conf"
  cp -p "$CONF" "$CONF.bak.soc-kit" || true
  cat "$NEW" > "$CONF"
  log "declared $(wc -l < "$MISS") list(s)"
else
  log "all referenced lists already declared"
fi

# ----------------------------------------------- 4. active-response install ---
log "installing active-response script into the container"
docker cp "$KIT_DIR/active-response/pfsense-block.py" "$MGR:/var/ossec/active-response/bin/pfsense-block.py"
docker exec "$MGR" chown root:wazuh /var/ossec/active-response/bin/pfsense-block.py
docker exec "$MGR" chmod 750 /var/ossec/active-response/bin/pfsense-block.py

if ! grep -qF 'SVM_SOC_KIT_AR BEGIN' "$CONF"; then
  log "appending active-response config"
  TMP="$WORK/conf.ar"; INCF="$WORK/inc"
  { printf '    <!-- SVM_SOC_KIT_AR BEGIN (managed by wazuh-soc-kit) -->\n'
    sed 's/^/    /' "$KIT_DIR/active-response/ossec-active-response.conf"
    printf '    <!-- SVM_SOC_KIT_AR END -->\n'; } > "$INCF"
  awk -v inc="$INCF" '{ a[NR]=$0 } /<\/ossec_config>/{ last=NR }
    END{ for(i=1;i<=NR;i++){ if(i==last){ while((getline l < inc)>0) print l; close(inc) } print a[i] } }' \
    "$CONF" > "$TMP"
  cat "$TMP" > "$CONF"
fi

# --------------------------------------------------------- 5. validate+restart
log "validating inside container (wazuh-analysisd -t)"
docker exec "$MGR" /var/ossec/bin/wazuh-analysisd -t > "$WORK/t.log" 2>&1 || true
if grep -Eq 'ERROR|CRITICAL' "$WORK/t.log"; then
  grep -E 'ERROR|CRITICAL' "$WORK/t.log" | head -n 30 >&2
  die "configuration test failed"
fi

log "restarting manager via wazuh-control"
docker exec "$MGR" /var/ossec/bin/wazuh-control restart
log "ruleset deployed to the docker stack. Next: scripts/test-wazuh-soc.sh (docker mode)"
