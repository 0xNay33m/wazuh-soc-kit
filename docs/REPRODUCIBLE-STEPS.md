# Reproducible deployment steps (Wazuh + UKCD ruleset + pfSense auto-block)

Everything below is driven by the kit in this folder. Run `deploy-wazuh-soc.sh`
on a fresh VM and you get the same SOC every time.

## 0. Lab topology (for reference)

| Component | Address | Notes |
|-----------|---------|-------|
| ESXi host | `192.168.10.3` | ESXi 7.0.3, `root` / `S0cR&d1#` |
| Operator host | `192.168.10.116` | your Windows box (no route into the lab subnet) |
| pfSense WAN | `192.168.10.109` (only :80 NAT) | `admin` / `pfsense` |
| pfSense LAN / gateway | `192.168.30.1` | the Wazuh AR SSHes here |
| mint-wazuh (Wazuh manager) | `192.168.30.10` | moref **5** (was `poweredOff`) |
| mint-end (demo app) | `192.168.20.198` | NovaTech target |
| VMs console/SSH password | `wizard` | all lab VMs |

## 1. Build the Wazuh node (fresh VM)

Ubuntu 22.04, >= 4 GB RAM (8 GB comfortable), 100 GB disk.

```bash
git clone <this-kit> wazuh-soc-kit      # or scp the folder across
cd wazuh-soc-kit
sudo ./deploy-wazuh-soc.sh --mode native --install
```

That single command:
1. installs **Wazuh 4.14 all-in-one** (indexer + manager + dashboard) via the
   official `wazuh-install.sh -a`;
2. clones **UK-Cyber-Defence/wazuh**;
3. drops this kit's custom rules/decoders/allowlist into the clone;
4. runs UKCD `tools/declare-lists.sh --no-restart lists seed-lists`;
5. runs UKCD `deploy.sh --no-restart --allow-dirty` (validates + rollback);
6. installs the pfSense **active-response** script and `ossec.conf` block;
7. validates with `wazuh-analysisd -t` and restarts the manager **once**;
8. builds + imports the attack dashboards;
9. runs `scripts/test-wazuh-soc.sh`.

Dashboard/API credentials:
```bash
tar -xf /root/wazuh-install-files.tar -C /root
cat /root/wazuh-install-files/wazuh-passwords.txt
```

Docker variant (fast, disposable, host-mounted ruleset pinned to 4.14):
```bash
sudo ./deploy-wazuh-soc.sh --mode docker --install
```

## 2. Why this order (don't reorder)

- **Lists first.** A rule using a CDB list that is not declared in `ossec.conf`
  is *silently dropped*. Declare on every analysing node before/with the rules.
- **One restart.** Rules, decoders, lists and the AR block are staged with
  `--no-restart`, validated together, and loaded with a single restart.
- **Validate + rollback.** `wazuh-analysisd -t` must be clean or the manager is
  not restarted (UKCD's `deploy.sh` restores its own backup).

## 3. pfSense wiring (one time, GUI + shell)

> Full, copy-pasteable walk-through: **`pfsense/README.md`**. Quick checklist below.

1. **SSH + root**
   - System ▸ Advanced ▸ Admin Access: tick **Enable Secure Shell**.
   - Shell once (`ssh admin@192.168.30.1`, chooser option **8**), `passwd root`.
   - Confirm `/etc/ssh/sshd_config` has `PermitRootLogin yes`.
2. **Alias `WZ_BLOCK`** – Firewall ▸ Aliases ▸ Add: Type `Host(s)`, one
   placeholder `198.51.100.254`, description `Wazuh auto-block`.
3. **Floating block rule** – Firewall ▸ Rules ▸ Floating: Action `Block`,
   Interface `WAN, LAN`, Source `WZ_BLOCK`, Destination `any`, **Log on**,
   `quick`, top of the list. Verify: `pfctl -sr | grep -c WZ_BLOCK` -> 3.
4. **Helper** (on pfSense):
   ```sh
   install -m 700 pfsense/pf-block.sh /root/pf-block.sh
   install -m 755 pfsense/wazuh_pf_block.php /usr/local/bin/wazuh_pf_block.php
   /root/pf-block.sh list      # placeholder only
   ```
5. **AR key on the manager**:
   ```bash
   ssh-keygen -t ed25519 -N '' -f /var/ossec/etc/pfsense_ar_key
   chown root:wazuh /var/ossec/etc/pfsense_ar_key
   ssh-copy-id -i /var/ossec/etc/pfsense_ar_key.pub root@192.168.30.1
   # optional overrides: /var/ossec/etc/soc-kit.env  (PFSENSE_HOST, SAFE_NETS, ...)
   ```
   `deploy-wazuh-soc.sh --with-pfsense-setup` automates this step (generates the
   key, writes `soc-kit.env`, prints the pfSense GUI steps). The `ssh-copy-id`
   still needs pfSense root, which only works via the GUI **Command Prompt**.

## 4. Verify end-to-end

```bash
sudo ./scripts/test-wazuh-soc.sh      # PASS/FAIL summary

# manual auto-block round-trip on the manager (simulates a Wazuh alert):
printf '%s\n%s\n' \
  '{"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"203.0.113.5"}}}}' \
  '{"command":"continue"}' | sudo python3 /var/ossec/active-response/bin/pfsense-block.py
# on pfSense:  pfctl -t WZ_BLOCK -T show   -> shows 203.0.113.5
printf '%s\n' '{"command":"delete","parameters":{"alert":{"data":{"srcip":"203.0.113.5"}}}}' \
  | sudo python3 /var/ossec/active-response/bin/pfsense-block.py
```

Real test: from a lab VM, attack the demo app (`sqlmap`/`nikto`) or brute-force
SSH; watch the alert fire, the AR block the source, and pfSense drop it.

## 5. Dashboards

```bash
OSD_PASS='<dashboard-admin-pass>' sudo ./dashboards/import-dashboards.sh
```
Imports "**SOC Kit - Attack Overview**" (timeline, severity, top attacker IPs,
MITRE techniques, attack types, per-agent) bound to `wazuh-alerts-*`. If a panel
is empty, confirm the index pattern exists and data is flowing; you can also
import the generator's NDJSON via **Stack Management ▸ Saved Objects ▸ Import**.
Adjust field names in `dashboards/build-dashboards.py` if your mapping differs.

## 6. ESXi access path (this lab specifically)

The operator host **cannot route** to `192.168.30.0/24` and ESXi SSH (:22) is
closed, so the only way in is **ESXi SOAP guest operations**:

```powershell
# from the operator host
.\scripts\esxi-guestops.ps1 -Action inventory
.\scripts\esxi-guestops.ps1 -Action poweron -Vm mint-wazuh
.\scripts\esxi-guestops.ps1 -Action exec -Vm mint-wazuh -GuestUser wizard -GuestPass wizard `
    -Cmd 'sudo bash /opt/wazuh-soc-kit/deploy-wazuh-soc.sh --mode native'
```

guest exec requires the VM **powered on** with **VMware Tools** running. If you
add a route/NAT from the operator host to `192.168.30.0/24` (e.g. an SSH tunnel
via pfSense) you can drop this and SSH in directly.

## 7. Rebuild loop (the whole point)

1. Snapshot the good `mint-wazuh` in ESXi ("soc-kit-v1").
2. Rebuild: revert snapshot **or** fresh VM ➜ `deploy-wazuh-soc.sh`.
3. Update rules later: edit `ruleset/custom/*` (or `git pull` upstream UKCD) and
   re-run `deploy-wazuh-soc.sh` — it re-deploys incrementally.
4. Keep environment-specific values (IPs, keys) in
   `/var/ossec/etc/soc-kit.env`, not in the rules.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Rules loaded but never fire | CDB list not declared -> re-run deploy; check `analysisd -t` warnings |
| `deploy.sh` refuses | clone is dirty -> kit passes `--allow-dirty`; add it for manual runs |
| AR never blocks | key not authorised, or `PFSENSE_HOST` wrong; test SSH by hand (§4) |
| Nothing in dashboards | index pattern missing or field names differ; adjust §5 |
| `analysisd -t` errors | a custom rule references a non-existent `if_sid`; fix and redeploy |
| guest exec fails | VM off or VMware Tools not running; power on first (§6) |

Rule-ID hygiene: this kit uses **190000-190999**. UKCD uses both 100xxx and
2xxx ranges, so keep new custom rules in 190000-190999 to avoid duplicate-ID
shadowing.

## 10. Session 2 findings (2026-12-14): active-response wiring

The environment already runs a very large ruleset (UKCD + a custom set; ~231k
rules enabled) and a `pfsense-block` active-response on rules
`100105,100106,100200-100208`. So adding the kit's rules under 100xxx collided
(duplicate-ID warnings) — I reverted those and left the manager's original config
intact (manager active). Two facts were proven:

1. **Detections fire.** `wazuh-logtest` with a real sshd line → rule **5710**
   (level 5), `srcip` extracted, MITRE T1110 — "Alert to be generated".
2. **The AR executes.** Feeding the AR script a synthetic alert produced the
   `check_keys` handshake and an SSH attempt to `root@192.168.30.1`, but pfSense
   replied `Permission denied (publickey…)` — the manager's key
   (`/var/ossec/etc/pfsense_ar_key.pub`, `ssh-ed25519 …k9Xv wazuh-ar@mint-wazuh`)
   is **not authorised on pfSense** (likely the pfSense VM was rolled back).

One-time fix to complete the auto-block (needs pfSense root, GUI or shell):

```sh
# on pfSense, as root:
mkdir -p /root/.ssh; chmod 700 /root/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINevMUvcMGE88mMIk5WfKC7myTJ2vCE1qKtPauMRk9Xv wazuh-ar@mint-wazuh' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
# then from the manager, verify:
ssh -i /var/ossec/etc/pfsense_ar_key -o BatchMode=yes root@192.168.30.1 'pfctl -t WZ_BLOCK -T show'
```
GUI alternative: pfSense ▸ System ▸ Advanced ▸ Admin Access (enable SSH) then
Diagnostics ▸ Command Prompt → run the `echo … >> /root/.ssh/authorized_keys`.
Also confirm the `WZ_BLOCK` alias + floating block rule exist (Diagnostics ▸
Command Prompt → `pfctl -t WZ_BLOCK -T show`).

Two gotchas hit live:
- pfSense's **root shell is tcsh/csh** — bash-isms like `$(...)` fail. Run compound
  commands via `sh -c '...'`, or use the GUI **Diagnostics ▸ Command Prompt**
  (which uses sh).
- Repeated failed key logins trip pfSense's **anti-bruteforce (sshguard)** and the
  manager then gets `Connection timed out` on :22. Clear it from the GUI Command
  Prompt: `pfctl -s Tables | grep -i ssh` then `pfctl -t sshguard -T flush`
  (or the table name shown). Then re-test from the manager.

(c) Dashboards: the importer was proven to generate the 8 saved objects
(`/tmp/dash.ndjson` on the manager) but the dashboard `admin` password is not a
default (admin/admin and kibanaserver/kibanaserver both 401). Import with the real
password:
```
curl -k -u admin:<DASHBOARD_PASS> -H 'osd-xsrf: true' \
  -F file=@/tmp/dash.ndjson 'https://localhost/api/saved_objects/_import?overwrite=true'
```

**RESOLVED (2026-12-14):** key authorised via the pfSense **GUI ▸ Diagnostics ▸
Command Prompt** (root shell there, not SSH). End-to-end verified from the
manager: AR `add` → `1/1 addresses added.`, `203.0.113.99` appeared in
`pfctl -t WZ_BLOCK -T show`; AR `delete` → `1/1 addresses deleted.`, IP gone.
Dashboards imported (`successCount:8`). Note: **pfSense refuses root SSH password
login** (root shell only via console/GUI); always use Diagnostics ▸ Command Prompt
for one-off root commands, and the AR key for the automated path.

## 9. Live verification (this lab, 2026-12-14)

Executed through ESXi SOAP guest operations against the running `mint-wazuh` VM
(no SSH needed; subnet is unrouted from the operator host):

| Step | Result |
|---|---|
| Guest OS | Linux Mint 22.3, user `wizard` |
| Wazuh | **v4.14.11** server, active |
| Before deploy | 2 rule files (only `local_rules.xml`) |
| `deploy.sh --allow-dirty` | config test **passed** (0 warnings), manager restarted, **deployment complete, RC=0** |
| After deploy | **224 rule files**, UKCD rule `231000` present, `wazuh-analysisd -t` clean, manager active |
| Detection test | sshd "Failed password" → **rule 5710 (level 5)**, `srcip 203.0.113.5` extracted, MITRE T1110.001, **alert generated** |

Notes:
- `esxi-guestops.ps1` was hardened for this host: it sends a `SOAPAction`
  (`urn:vim25/7.0`) header, targets the real sub-managers
  (`ha-guest-operations-process-manager` / `...-file-manager`), rewrites the
  download URL host, escapes XML, and groups the command so redirects capture
  all output.
- `wazuh-logtest` needs a **full syslog header** (e.g.
  `Dec 14 10:00:00 host sshd[pid]: Failed password ...`) or it reports
  "No decoder matched" — a test-harness detail, not a ruleset problem. Feed
  fully-formed lines (the kit's `test-wazuh-soc.sh` does).

