# Attack visualizations (dashboards)

`dashboards/build-dashboards.py` generates the saved objects; `import-dashboards.sh`
imports them. All panels read the `wazuh-alerts-*` index pattern (Wazuh writes
alerts there) and use the standard Wazuh alert fields.

## The combined dashboard: "SOC Kit - Attack Overview"

| Panel | Type | Aggregation | Shows |
|---|---|---|---|
| Attack timeline | area | count over `timestamp` | attack *rate* over time, spikes = campaigns |
| Severity (level) | pie | terms `rule.level` | how bad alerts are (10-15 = act) |
| Top attacker IPs | table | terms `data.srcip` | who is hitting you most |
| MITRE ATT&CK | table | terms `rule.mitre.technique` | techniques used (coverage/TTP view) |
| Attack types | table | terms `rule.description` | which detections fire (SQLi, brute force, ...) |
| Detections by agent | table | terms `agent.name` | which host/sensor is the source |

## One view per attack type (build/duplicate in the UI for drill-down)

These are the "per-attack" views worth pinning. Data comes from the SOC kit
rules (`ruleset/custom/local_rules.xml`) and the UKCD ruleset.

| Attack | Rule(s) | Filter to add in the panel (`filter`/KQL) |
|---|---|---|
| Web attack (SQLi/XSS/traversal/cmdi) | 100200, 100204 | `rule.groups: web` |
| SSH / auth brute force | 100106, 5763, 5720 | `rule.groups: authentication_failures` |
| Port scan / recon | 100105 | `rule.groups: recon` |
| IDS (Suricata) high severity | 100110, 86601 | `rule.groups: ids` |
| pfSense blocked traffic | 100100, 100103 | `rule.groups: pfsense` |
| Multi-vector critical | 100208 | `rule.groups: critical` |
| **Auto-blocked sources** | AR firings | `rule.groups: autoblock` |
| Allowlisted (suppressed) | 100300 | `rule.groups: soc_kit` (level 0) |

To create a per-attack view quickly: **Dashboards ▸ Create ▸ Visualization**,
pick the `wazuh-alerts-*` index pattern, use a **table** with metric `Count` and
a terms bucket on `data.srcip`, then add the filter from the table above and
**Save**. Add it to "SOC Kit - Attack Overview".

## Auto-block view (proves the loop)

The pfSense active response writes to `/var/ossec/logs/active-responses.log` on
the manager. To surface blocks in the dashboard:

1. Feed that log back into Wazuh (or use a `<localfile>` entry in `ossec.conf`):
   ```xml
   <localfile>
     <log_format>syslog</log_format>
     <location>/var/ossec/logs/active-responses.log</location>
   </localfile>
   ```
2. A panel filtered on `rule.groups: autoblock` (or a terms table on `data.srcip`)
   shows exactly who has been blocked and when.
3. On pfSense, `pfctl -t WZ_BLOCK -T show` is the authoritative live blocklist.

## Customizing field names

Different Wazuh versions/decoders may name fields slightly differently. Open one
alert in **Discover**, note the exact field paths, and update the corresponding
`terms_bucket("...")` calls at the top of `build-dashboards.py`, then re-run
`import-dashboards.sh`. The generator always overwrites the previous objects
(`_import?overwrite=true`).

## Data prerequisites (so panels aren't empty)

- Agents/log sources must actually send events (pfSense syslog, Suricata EVE,
  web-accesslog, sshd).
- The index pattern `wazuh-alerts-*` must exist (Wazuh creates it on first alert).
- Time picker must cover the window where attacks happened.

## Blank panels? (common cause)

If the dashboard opens but every panel is empty, the visualizations' index binding
is missing. Each visualization's `kibanaSavedObjectMeta.searchSourceJSON` MUST
contain `"indexRefName":"kibanaSavedObjectMeta.searchSourceJSON.index"` and a
matching `references` entry to the `wazuh-alerts-*` index-pattern. The kit's
`build-dashboards.py` sets this (`indexRefName`) and does **not** import/overwrite
the index pattern (importing one with `fields:"[]"` would wipe the real field
list). After fixing, re-import and hard-refresh the browser (Ctrl+F5); set the
time picker to Last 24 hours / 7 days. If the pattern still shows no fields:
Stack Management ▸ Index Patterns ▸ `wazuh-alerts-*` ▸ **Refresh field list**.

Also: the dashboard's `panelsJSON` MUST be a JSON **array** of panels, each with
`panelRefName` referencing a `references` entry named `panel_1`, `panel_2`, …
(`{"gridData":…,"panelIndex":"1","panelRefName":"panel_1"}`, ref
`{"name":"panel_1","type":"visualization","id":"socviz-timeline"}`). If it is an
object map, OSD throws `appState.panels.some is not a function` and the dashboard
renders blank. The kit's generator now emits the array form.

## Layout (v2 - clearer, time-oriented)

The dashboard "**Wazuh SOC - Attack Overview**" (opens on Last 24h) contains:

1. **Attack Timeline - all alerts over time** (area) - the "what happened when" line.
2. **Attack Types over Time (stacked)** (area) - when each *kind* of attack occurred.
3. **Recent Attacks (latest first)** (saved search, columns: time, rule.level,
   rule.description, data.srcip, agent.name) - the literal event log by time.
4. **Severity Distribution (rule.level)** (donut).
5. **Top Attacker Source IPs (data.srcip)** (table).
6. **Attack Types (rule.description)** (table).
7. **MITRE ATT&CK Techniques** (table).
8. **Detections by Agent (agent.name)** (table).

Note: `agent.name` is the **monitored host** (the Wazuh agent name). In this lab the
manager's own host reports as `wizard-virtual-machine` (the `mint-wazuh` VM), not
the attacker; the attacker (`parrot`) only appears if you enroll a Wazuh agent on it.

## MITRE techniques seen in this lab (30 days, live)

| Technique (rule.mitre.technique) | Alerts | Meaning / source in this lab |
|---|---|---|
| **Valid Accounts** (T1078) | 222 | ALL from rule **5501 "PAM: Login session opened."** = successful logins (benign auth‑success), not an account named "68" |
| Sudo and Sudo Caching (T1548) | 212 | sudo use |
| Remote Services (T1021) | 79 | remote login/services |
| Exploit Public‑Facing Application (T1190) | 14 | web/app attacks |
| Network Service Discovery (T1046) | 9 | scanning |
| Stored Data Manipulation | 8 | data changes |
| Brute Force (T1110) / Password Guessing / Wordlist Scanning | ~20 | auth abuse |
| File and Directory Discovery | 6 | enumeration |
| Process Injection, Command/Scripting Interpreter, JavaScript, Network Sniffing, Vulnerability Scanning | 2–4 each | misc |
| Create Account, Disable/Modify Tools | 1 each | misc |

The **number beside a technique is a count of alerts**, not an ID. The MITRE panel
was retitled to make this obvious: "MITRE ATT&CK Techniques (TTPs) - e.g. T1078
Valid Accounts (logins), T1548 Sudo, T1190 Exploit".
