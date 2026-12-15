# Wazuh SOC Kit — Deployment Guide (by environment type)

This guide shows how to deploy the **wazuh-soc-kit** reproducibly in different
environments, from a throwaway lab to production. The kit installs Wazuh (manager
+ indexer + dashboard), layers the **UK-Cyber-Defence/wazuh** ruleset, adds the
kit's custom attack rules + pfSense active‑response, and imports attack
dashboards. Everything is idempotent — re-running only applies what changed.

> Base ruleset: UK-Cyber-Defence/wazuh (Wazuh **4.14**, native `/var/ossec`).
> Kit entry point: `deploy-wazuh-soc.sh`.

## 1. Choose your environment

| # | Environment | Use when | Installer | Manager layout |
|---|-------------|----------|-----------|----------------|
| A | **Docker single-node** | Fast, disposable lab / demo / CI | `install/install-wazuh-docker.sh` | containers, host-mounted ruleset |
| B | **Native all-in-one (Ubuntu/Debian)** | Single-VM production-like, parity with the lab | `install/install-wazuh-native.sh` | `/var/ossec` |
| C | **Adopt on existing Wazuh 4.14** | You already run a manager (this lab) | ruleset only | `/var/ossec` |
| D | **Cluster (master + workers)** | Scale / HA | native per node | `/var/ossec`, cluster |
| E | **RHEL/CentOS/Rocky** | Enterprise base image | native (packages) | `/var/ossec` |
| F | **Nested lab behind pfSense (ESXi)** | Air‑gapped pentest lab (this build) | native + guest‑ops | `/var/ossec` |

Decision shortcut:
- Just want to *see it work* in 10 min → **A (docker)**.
- Want it *like the lab / a single VM* → **B (native all-in-one)**.
- Already have a manager → **C (adopt)**.
- Need resilience/scale or enterprise OS → **D / E**.

## 2. Prerequisites (all environments)

- **Manager host**: 4 vCPU, **8 GB RAM** (min 4 GB), 100 GB disk, Ubuntu 22.04/24.04
  (B/C) or RHEL 8/9 (E).
- **Network / ports** (open on the manager):
  - `1514/tcp` agent events, `1515/tcp` agent enrollment, `55000/tcp` Wazuh API,
    `443/tcp` dashboard, `9200/tcp` indexer (internal only).
- **Outbound internet** on the manager (to clone the UKCD repo and pull packages),
  or a pre-staged copy of the repo.
- **git** (the deploy clones + runs the UKCD `deploy.sh`).
- **Agent sources** already shipping logs to `archives`/`alerts` (pfSense syslog,
  Suricata EVE, sshd, web access logs) for detections to fire.
- The kit folder on the manager (git clone / scp / `wazuh-soc-kit/`).

## 3. Common steps (what `deploy-wazuh-soc.sh` does)

```
1. (--install) install Wazuh 4.14 (all-in-one native OR docker stack)
2. clone UK-Cyber-Defence/wazuh
3. copy the kit's custom rules/decoders/allowlist into the clone
4. tools/declare-lists.sh --no-restart lists seed-lists   (declare CDB lists)
5. deploy.sh --no-restart --allow-dirty                    (install + validate + rollback)
6. install pfSense active-response script + ossec.conf block
7. wazuh-analysisd -t  then restart the manager ONCE
8. build + import the attack dashboards
9. run scripts/test-wazuh-soc.sh  (PASS/FAIL)
```

Flags: `--mode native|docker` · `--install` · `--skip-dashboards` · `--with-pfsense-setup` · `--ukcd-ref <ref>` · `-y`.

### The universal one-liner (native all-in-one)

```bash
git clone <your-kit> wazuh-soc-kit && cd wazuh-soc-kit
sudo ./deploy-wazuh-soc.sh --mode native --install
```

Then verify: `sudo ./scripts/test-wazuh-soc.sh`

## 4. Environment A — Docker single‑node (fastest lab)

Pre-reqs: Ubuntu host with Docker + `docker compose`, 8 GB RAM.

```bash
cd wazuh-soc-kit
sudo ./deploy-wazuh-soc.sh --mode docker --install
```

What happens: `install-wazuh-docker.sh` clones `wazuh/wazuh-docker` **pinned to
`v4.14.0`** (upstream `main` is now 5.x — do not use it with this ruleset),
generates certs, brings up indexer+manager+dashboard, and bind‑mounts
`/opt/wazuh-soc/ruleset` into the manager so the ruleset is persistent and
host‑editable. `deploy-ruleset-docker.sh` then copies UKCD rules/decoders/lists,
declares CDB lists in the mounted `ossec.conf`, validates with the container's
`wazuh-analysisd -t`, and restarts with `wazuh-control`.

- Dashboard: `https://<host>/` — credentials in `single-node/config/credentials/*.env`.
- Rules live on the host at `/opt/wazuh-soc/ruleset/{rules,decoders,lists}`.
- Verify: `sudo ./scripts/test-wazuh-soc.sh` (auto-detects docker mode).

## 5. Environment B — Native all‑in‑one (Ubuntu/Debian, production‑like)

```bash
git clone <your-kit> wazuh-soc-kit && cd wazuh-soc-kit
sudo ./deploy-wazuh-soc.sh --mode native --install
```

`install-wazuh-native.sh` runs the official `wazuh-install.sh -a` (indexer +
manager + dashboard on one host). Credentials are written to
`/root/wazuh-install-files.tar`.

```bash
tar -xf /root/wazuh-install-files.tar -C /root    # wazuh-passwords.txt
systemctl status wazuh-manager wazuh-indexer wazuh-dashboard
```

Notes:
- Min 4 GB (8 GB recommended); raise indexer heap in
  `/etc/wazuh-indexer/jvm.options`.
- Everything is under `/var/ossec`, so the UKCD `deploy.sh` runs unchanged.

## 6. Environment C — Adopt on an existing Wazuh 4.14

When a manager already exists (like this lab), skip installation and only lay the
ruleset + active‑response:

```bash
sudo ./deploy-wazuh-soc.sh --mode native        # NO --install
```

or manually, exactly as UKCD intends:

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh.git /opt/wazuh-ukcd
sudo /opt/wazuh-ukcd/tools/declare-lists.sh --no-restart lists seed-lists
sudo /opt/wazuh-ukcd/deploy.sh --allow-dirty
```

**Rule‑ID collisions** (important if you already have custom rules): Wazuh drops
duplicate IDs ("Rule ID 'X' is duplicated…"). Check before adding:

```bash
grep -rl '<rule id="100106"' /var/ossec/etc/rules/   # etc.
```

If taken, use a free high range (e.g. `995000+`) and add those IDs to the
active‑response `<rules_id>`. The kit's `ruleset/custom/local_rules.xml` shows
the pattern.

## 7. Environment D — Cluster (master + workers)

Deploy Wazuh cluster per upstream docs (indexer cluster + manager master/workers +
dashboard). Then, crucially:

```bash
# on the MASTER and on EACH WORKER: declare the CDB lists first
sudo /opt/wazuh-ukcd/tools/declare-lists.sh --no-restart lists seed-lists
# on the MASTER only: deploy the ruleset (cluster replicates rules/decoders/lists)
sudo /opt/wazuh-ukcd/deploy.sh --no-restart --allow-dirty
# then restart the master once
sudo systemctl restart wazuh-manager
```

`ossec.conf` is **never** replicated by the cluster — a rule whose list is not
declared on a worker is dropped there. Declare lists on every analysing node.

## 8. Environment E — RHEL / CentOS / Rocky

```bash
# add the Wazuh repo (see documentation.wazuh.com for the exact gpg key), then:
sudo dnf install -y wazuh-manager wazuh-indexer wazuh-dashboard
```
Then adopt the ruleset exactly as in Environment C (declare-lists + deploy.sh).
Notes: open the manager ports in `firewalld`; if SELinux is enforcing, keep
`/var/ossec` contexts intact (do not `chcon` the rules), and use the packaged
`/etc/wazuh-indexer` sizing.

## 9. Environment F — Nested lab behind pfSense (ESXi) — this build

Topology: `operator (192.168.10.116) → ESXi 7.0.3 (192.168.10.3) → pfSense
(WAN 192.168.10.109, LAN 192.168.30.1) → mint-wazuh 192.168.30.10 / mint-end
192.168.20.198`, attacker `parrot 192.168.10.104`.

Key constraint: the operator host **cannot route** to `192.168.30.0/24` and ESXi
SSH is closed, so everything goes through **ESXi SOAP guest operations**
(`scripts/esxi-guestops.ps1`). Guest exec needs the VM powered on with VMware
Tools.

```powershell
# power on + run the deploy inside the manager via guest-ops
.\wazuh-soc-kit\scripts\esxi-guestops.ps1 -Action poweron -Vm mint-wazuh
.\wazuh-soc-kit\scripts\esxi-guestops.ps1 -Action exec -Vm mint-wazuh -GuestUser wizard -GuestPass wizard `
  -Cmd 'sudo bash /opt/wazuh-soc-kit/deploy-wazuh-soc.sh --mode native'
```

pfSense one-time wiring (alias `WZ_BLOCK`, floating block rule, PHP helper) and
the AR key are covered in `REPRODUCIBLE-STEPS.md` §3 and §10. Add the manager's
`pfsense_ar_key.pub` to pfSense **via GUI ▸ Diagnostics ▸ Command Prompt** (pfSense
refuses root SSH password login and its shell is csh).