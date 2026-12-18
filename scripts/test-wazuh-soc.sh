#!/usr/bin/env bash
# =============================================================================
#  test-wazuh-soc.sh - self-test the SOC kit deployment.
#  Works for native (/var/ossec) and docker (single-node-wazuh.manager).
#  Prints PASS/FAIL for: manager state, ruleset load, custom rules, CDB lists,
#  active-response, and logtest of representative attacks (full syslog lines).
#
#  Usage: sudo ./test-wazuh-soc.sh
# =============================================================================
set -uo pipefail
MGR="single-node-wazuh.manager"
PASS=0; FAIL=0
ok(){  printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad(){ printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
hdr(){ printf '\n== %s ==\n' "$*"; }

if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -qx "$MGR"; then
  MODE=docker
elif [[ -x /var/ossec/bin/wazuh-analysisd ]]; then
  MODE=native
else
  echo "No manager found (native or docker)."; exit 2
fi
echo "mode=$MODE"

mgr(){ if [[ $MODE == docker ]]; then docker exec -i "$MGR" sh -c "$1"; else sh -c "$1"; fi; }
mgr_out(){ if [[ $MODE == docker ]]; then docker exec -i "$MGR" sh -c "$1" 2>&1; else sh -c "$1" 2>&1; fi; }
logtest(){ local f; f=$(mktemp); printf '%s\n' "$@" > "$f"
  if [[ $MODE == docker ]]; then docker exec -i "$MGR" /var/ossec/bin/wazuh-logtest < "$f"
  else /var/ossec/bin/wazuh-logtest < "$f"; fi 2>&1; rm -f "$f"; }

hdr "manager state"
mst="$(mgr_out "/var/ossec/bin/wazuh-control status")"
if grep -q "wazuh-analysisd is running" <<<"$mst"; then
  ok "wazuh-analysisd running"
else
  # right after a deploy the manager may still be starting; wait up to ~30s
  started=0
  for _ in $(seq 1 15); do
    sleep 2
    mst="$(mgr_out "/var/ossec/bin/wazuh-control status")"
    if grep -q "wazuh-analysisd is running" <<<"$mst"; then started=1; break; fi
  done
  (( started )) && ok "wazuh-analysisd running (after wait)" || bad "wazuh-analysisd not running"
fi

hdr "ruleset load (wazuh-analysisd -t)"
tst="$(mgr_out "/var/ossec/bin/wazuh-analysisd -t")"
if grep -Eq 'ERROR|CRITICAL' <<<"$tst"; then
  bad "analysisd -t reported errors"
  grep -E 'ERROR|CRITICAL' <<<"$tst" | head -n 5
else ok "analysisd -t clean"; fi

hdr "ruleset contents"
n=$(mgr "/bin/sh -c 'ls /var/ossec/etc/rules/*.xml 2>/dev/null | wc -l'" | tr -d '\r')
(( n > 50 )) && ok "rule files installed: $n" || bad "unexpectedly few rule files: $n"
mgr "grep -l '231000' /var/ossec/etc/rules/*.xml" >/dev/null 2>&1 && ok "UKCD rules present" || bad "UKCD rules missing"
mgr "grep -q 'id=\"190200\"' /var/ossec/etc/rules/900000-soc-kit.xml" >/dev/null 2>&1 && ok "SOC kit custom rules present" || bad "SOC kit custom rules missing"
mgr "test -s /var/ossec/etc/lists/wz_allowlist" >/dev/null 2>&1 && ok "CDB allowlist present" || bad "CDB allowlist missing"
mgr "test -s /var/ossec/etc/decoders/910000-pfsense_decoders.xml" >/dev/null 2>&1 && ok "pfSense decoders present" || bad "pfSense decoders missing"

hdr "active response"
mgr "grep -q 'pfsense-block' /var/ossec/etc/ossec.conf" >/dev/null 2>&1 && ok "pfsense-block present in ossec.conf" || bad "pfsense-block NOT in ossec.conf"
if mgr "test -f /var/ossec/active-response/bin/pfsense-block.py" >/dev/null 2>&1; then
  ok "AR script installed"
  mgr_out "/usr/bin/env python3 -c \"import py_compile,sys; py_compile.compile('/var/ossec/active-response/bin/pfsense-block.py', doraise=True)\"; echo rc=$?" | grep -q 'rc=0' \
    && ok "AR script compiles" || bad "AR script fails to compile"
else bad "AR script missing"; fi

hdr "logtest - representative attacks (full syslog lines)"
out="$(logtest 'Dec 14 10:00:00 fw sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 55555 ssh2')"
grep -q "id: '190106'" <<<"$out" && ok "SSH brute-force rule 190106 fired" || bad "rule 190106 did not fire (check decoder)"
out="$(logtest '10.0.0.9 - - [14/Dec/2026:10:00:00 +0000] "GET /item?id=1%20union%20select%201,2,3 HTTP/1.1" 200 512')"
grep -Eq "id: '(190200|190204)'" <<<"$out" && ok "web-attack rule 190200/190204 fired" || bad "web-attack rules did not fire"
out="$(logtest '<134>Dec 14 10:00:00 fw filterlog: 5,,,1000000103,vmx0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,203.0.113.66,192.168.30.10,54321,80,0,S,1,2,3,4')"
grep -Eq "id: '(190103|190100)'" <<<"$out" && ok "pfSense blocked-traffic rule fired" || bad "pfSense rule did not fire"

hdr "dashboard API"
if curl -ks --max-time 5 -o /dev/null https://localhost:55000/ ; then ok "Wazuh API reachable on :55000"; else bad "Wazuh API not reachable on :55000"; fi

hdr "summary"
printf 'PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
(( FAIL == 0 )) && echo "RESULT: OK" || echo "RESULT: ATTENTION NEEDED"