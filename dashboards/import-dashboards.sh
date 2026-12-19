#!/usr/bin/env bash
# =============================================================================
#  import-dashboards.sh - build the SOC kit dashboards and import them into the
#  Wazuh dashboard (OpenSearch Dashboards) saved-objects API.
#
#  Env / args:
#    OSD_URL   (default https://localhost)
#    OSD_USER  (default admin)
#    OSD_PASS  (REQUIRED unless the dashboard is unauthenticated)
#    TENANT    (default private)
#
#  Usage: OSD_PASS='...' ./import-dashboards.sh
# =============================================================================
set -Eeuo pipefail
KIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
OSD_URL="${OSD_URL:-https://localhost}"
OSD_USER="${OSD_USER:-admin}"
OSD_PASS="${OSD_PASS:-}"
TENANT="${TENANT:-private}"
INDEX_PATTERN="${INDEX_PATTERN:-wazuh-alerts-*}"

log(){ printf '[import-dashboards] %s\n' "$*" >&2; }
die(){ log "ERROR: $*"; exit 1; }

[[ -n "$OSD_PASS" ]] || die "set OSD_PASS (dashboard admin password)"
command -v python3 >/dev/null || die "python3 required"
# ensure the raw + alert index patterns exist so Discover can query them
ensure_ip(){ local id="$1" title="$2" c; c=$(curl -ks -o /dev/null -w '%{http_code}' -u "${OSD_USER}:${OSD_PASS}" -H 'osd-xsrf: true' -H "securitytenant: ${TENANT}" -H 'Content-Type: application/json' -X POST "${OSD_URL}/api/saved_objects/index-pattern/${id}" -d "{\"attributes\":{\"title\":\"${title}\",\"timeFieldName\":\"timestamp\"}}" || true); [ "$c" = "409" ] && curl -ks -o /dev/null -u "${OSD_USER}:${OSD_PASS}" -H 'osd-xsrf: true' -H "securitytenant: ${TENANT}" -H 'Content-Type: application/json' -X PUT "${OSD_URL}/api/saved_objects/index-pattern/${id}" -d "{\"attributes\":{\"title\":\"${title}\",\"timeFieldName\":\"timestamp\"}}" || true; }
ensure_ip wazuh-archives 'wazuh-archives-*'
ensure_ip wazuh-alerts 'wazuh-alerts-*'


NDJSON="$(mktemp --suffix=.ndjson)"; trap 'rm -f "$NDJSON"' EXIT
python3 "$KIT_DIR/dashboards/build-dashboards.py" --index-pattern "$INDEX_PATTERN" > "$NDJSON"
log "built $(wc -l < "$NDJSON") saved objects for index pattern $INDEX_PATTERN"

log "importing into $OSD_URL (tenant=$TENANT, overwrite=true)"
HTTP="$(curl -ks -o /tmp/osd-import.out -w '%{http_code}' \
  -u "${OSD_USER}:${OSD_PASS}" \
  -H 'osd-xsrf: true' \
  -H 'securitytenant: '"$TENANT" \
  -F "file=@${NDJSON};type=application/ndjson" \
  "${OSD_URL}/api/saved_objects/_import?overwrite=true" || true)"
log "HTTP $HTTP"
if [[ "$HTTP" != "200" ]]; then
  sed -n '1,40p' /tmp/osd-import.out >&2
  die "import failed. Check OSD_PASS/URL, or import dashboards/ (after running build-dashboards.py) via Stack Management > Saved Objects."
fi
log "dashboard 'SOC Kit - Attack Overview' imported."
log "If visualisations look empty, confirm the index pattern '$INDEX_PATTERN'"
log "exists (Stack Management > Index Patterns) and that alerts are flowing."
