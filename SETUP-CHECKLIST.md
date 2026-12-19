# Setup Checklist

End-to-end, sequential setup for the Wazuh SOC Kit (Wazuh manager + pfSense).
Complete the steps in order and confirm the expected result before continuing.

**Roles:** `[MGR]` Wazuh manager · `[PF]` pfSense · `[SRC]` log sources · `[ATT]` attacker VM

**Defaults (adjust if yours differ):**

| Item | Value |
|------|-------|
| Wazuh manager | `192.168.30.10` |
| pfSense LAN | `192.168.30.1` |
| pf table / alias | `WZ_BLOCK` |
| Active-Response key | `/var/ossec/etc/pfsense_ar_key` |
| pfSense helper | `/usr/local/bin/wazuh_pf_block.php` |

---

## Step 0 - Prerequisites

- [ ] Manager: Ubuntu 22.04/24.04, 4+ vCPU, 8 GB RAM, ~100 GB disk, root, internet
- [ ] Manager: `git` installed (`apt-get update && apt-get install -y git`)
- [ ] Kit folder on the manager: `/opt/wazuh-soc-kit`
- [ ] pfSense: GUI admin credentials and a settable root password
- [ ] A target to attack and its URL

## Step 1 - [MGR] Install Wazuh 4.14

Skip if a 4.14 manager already exists.

```bash
cd /opt/wazuh-soc-kit
sudo ./deploy-wazuh-soc.sh --mode native --install
# disposable Docker lab instead: --mode docker --install
```

Expected: the installer completes and the manager is active.

- [ ] Extract credentials: `tar -xf /root/wazuh-install-files.tar -C /root`
- [ ] Note the dashboard and API passwords in `/root/wazuh-install-files/wazuh-passwords.txt`

## Step 2 - [MGR] Deploy the kit (rules, decoders, active response)

```bash
sudo ./deploy-wazuh-soc.sh --mode native --with-pfsense-setup
```

This clones the UKCD ruleset, merges the custom rules / decoders / allowlist,
declares the CDB lists, installs the Active-Response script and its `ossec.conf`
block, validates with `wazuh-analysisd -t`, and restarts the manager once.

Expected: `wazuh-manager active` and a printed pfSense Active-Response public key.

**Getting the Active-Response public key**

`--with-pfsense-setup` creates the keypair at `/var/ossec/etc/pfsense_ar_key`
(private) and `/var/ossec/etc/pfsense_ar_key.pub` (public). Print the **public**
key on the manager and copy the single `ssh-ed25519 ...` line; it is pasted onto
pfSense in Step 7. The private key never leaves the manager.

```bash
# print the public key (one line)
sudo cat /var/ossec/etc/pfsense_ar_key.pub
```

If the file is missing (for example, you deployed without `--with-pfsense-setup`),
create the keypair first, then print the public key:

```bash
sudo ssh-keygen -t ed25519 -N '' -C "wazuh-ar@$(hostname -s)" \
     -f /var/ossec/etc/pfsense_ar_key
sudo chown root:wazuh /var/ossec/etc/pfsense_ar_key
sudo chmod 600 /var/ossec/etc/pfsense_ar_key
sudo cat /var/ossec/etc/pfsense_ar_key.pub
```

- [ ] Public key printed and copied (used in Step 7)
- [ ] Optional overrides live in `/var/ossec/etc/soc-kit.env`

## Step 3 - [PF] Enable SSH and root login

- [ ] **System > Advanced > Admin Access**: enable **Secure Shell (sshd)**
- [ ] **Diagnostics > Command Prompt** (root): `passwd root`
- [ ] Confirm `grep PermitRootLogin /etc/ssh/sshd_config` returns `PermitRootLogin yes`

pfSense rejects root SSH password login; the manager authenticates with a key.

## Step 4 - [PF] Create the WZ_BLOCK alias (pf table)

**Firewall > Aliases > Add**

| Field | Value |
|-------|-------|
| Name | `WZ_BLOCK` |
| Type | `Host(s)` |
| IP | `198.51.100.254` (placeholder) |
| Description | `Wazuh auto-block` |

Save / Apply.

- [ ] **Diagnostics > Command Prompt**: `pfctl -s Tables | grep -i WZ_BLOCK` lists the table

## Step 5 - [PF] Add the floating block rule

**Firewall > Rules > Floating > Add**

| Field | Value |
|-------|-------|
| Action | `Block` |
| Interface | `WAN`, `LAN` |
| Source | Single host or alias -> `WZ_BLOCK` |
| Destination | `any` |
| Log | enabled |
| Description | `Wazuh auto-block` |

Save / Apply and move the rule to the top (quick enabled).

- [ ] **Diagnostics > Command Prompt**: `pfctl -sr | grep -c WZ_BLOCK` returns `3`

## Step 6 - [PF] Install the helpers

The helpers ship in the repo under `pfsense/` (`pf-block.sh` and
`wazuh_pf_block.php`). Put them on pfSense with one of the methods below, then set
permissions. pfSense refuses root SSH *password* login, so scp needs the
Active-Response key (authorized in Step 7) - otherwise use the GUI method now.

**Method A - GUI paste (no scp; works before the key step)**

pfSense **Diagnostics > Edit File**: create each file, paste the matching repo
contents, and Save:

- `/root/pf-block.sh` - contents of `pfsense/pf-block.sh`
- `/usr/local/bin/wazuh_pf_block.php` - contents of `pfsense/wazuh_pf_block.php`

Then **Diagnostics > Command Prompt** (runs as root):

```sh
chmod 700 /root/pf-block.sh
chmod 755 /usr/local/bin/wazuh_pf_block.php
/root/pf-block.sh list
```

**Method B - scp from the Wazuh manager (do Step 7 first so the key is authorized)**

From the manager, inside the kit repo:

```sh
KEY=/var/ossec/etc/pfsense_ar_key
scp -i $KEY pfsense/pf-block.sh        root@192.168.30.1:/root/pf-block.sh
scp -i $KEY pfsense/wazuh_pf_block.php root@192.168.30.1:/usr/local/bin/wazuh_pf_block.php
ssh -i $KEY root@192.168.30.1 'chmod 700 /root/pf-block.sh; chmod 755 /usr/local/bin/wazuh_pf_block.php; /root/pf-block.sh list'
```

- [ ] `/root/pf-block.sh list` prints only `198.51.100.254`

## Step 7 - [PF] Authorize the manager's Active-Response key

In **Diagnostics > Command Prompt** (root), paste all three lines, replacing
`<KEY>` with the `ssh-ed25519 ...` key from Step 2:

```sh
mkdir -p /root/.ssh && chmod 700 /root/.ssh
printf '%s\n' '<KEY>' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
```

## Step 8 - [MGR] Verify the manager can reach pfSense

```bash
KEY=/var/ossec/etc/pfsense_ar_key
ssh -i $KEY -o BatchMode=yes root@192.168.30.1 \
    '/usr/local/bin/php -f /usr/local/bin/wazuh_pf_block.php add 203.0.113.5'
# -> 1/1 addresses added.
ssh -i $KEY -o BatchMode=yes root@192.168.30.1 'pfctl -t WZ_BLOCK -T show'
# -> includes 203.0.113.5
ssh -i $KEY -o BatchMode=yes root@192.168.30.1 \
    '/usr/local/bin/php -f /usr/local/bin/wazuh_pf_block.php delete 203.0.113.5'
# -> 1/1 addresses deleted.
```

## Step 9 - [MGR] Import the dashboards

```bash
OSD_PASS='<dashboard-admin-password>' sudo ./dashboards/import-dashboards.sh
```

Environment: `OSD_URL=https://localhost`, `OSD_USER=admin`, `INDEX_PATTERN=wazuh-alerts-*`.

Expected: `HTTP 200` and `dashboard 'SOC Kit - Attack Overview' imported`.

- [ ] Open `https://192.168.30.10/` and confirm the dashboard

## Step 10 - [SRC] Feed logs

Detections and auto-block require events to reach the manager.

- [ ] pfSense: **Services > Syslog > Remote Logging** to the manager
- [ ] Suricata (optional): ship `eve.json` to the manager
- [ ] Protected hosts: enroll Wazuh agents (`1514/tcp` events, `1515/tcp` enrollment)
- [ ] Confirm fresh `wazuh-alerts-*` documents appear in **Discover**

## Step 11 - [MGR] Self-test

```bash
sudo ./scripts/test-wazuh-soc.sh
```

Expected: PASS for manager state, `analysisd -t`, rule files, UKCD (`231000`),
custom rules (`190200`), CDB allowlist, Active Response present and compiling,
and logtest firing `190106` (SSH), `190200`/`190204` (web), `190103`/`190100`
(pfSense). Final line: `RESULT: OK`.

## Step 12 - [MGR] Synthetic auto-block check

```bash
printf '%s\n%s\n' \
  '{"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"203.0.113.50"}}}}' \
  '{"command":"continue"}' | sudo python3 /var/ossec/active-response/bin/pfsense-block.py
```

- [ ] pfSense: `pfctl -t WZ_BLOCK -T show` shows `203.0.113.50`
- [ ] Clean up: `pfctl -t WZ_BLOCK -T delete 203.0.113.50`
- [ ] A real attack raises an alert and the source is added to `WZ_BLOCK`, then expires

## Step 13 - [ATT] Attack simulation

Copy `attacks/attack_sim.sh` to the attacker VM and make it executable.

```bash
./attack_sim.sh --target http://<TARGET> --src <ATTACK_IP>          # one-by-one
./attack_sim.sh --auto --target http://<TARGET> --src <ATTACK_IP>   # capture run
```

Options: `--target URL`, `--src IP`, `--auto`, `--delay S`, `--no-color`.
Output: `~/soc_attack_sim_<timestamp>/{results.tsv,report.md,attack_run.log}`.

Expected: `PASSING - request REACHED the target` when allowed; `BLOCKING ... NO
REPLY - connection TIMED OUT` when the source is in `WZ_BLOCK`.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Table updates but nothing is blocked | Step 5 rule missing or not at the top |
| `pfctl: Table does not exist` | Step 4 alias not created |
| `Permission denied (publickey)` | Step 7 key not authorized, or a different key is on the manager |
| pfSense `:22` times out after retries | sshguard tripped: `pfctl -s Tables \| grep -i ssh`, then `pfctl -t sshguard -T flush` |
| `php: not found` or no output | Step 6 helper path is wrong |
| `analysisd -t` errors | Fix the offending `if_sid` in `ruleset/custom/*` and redeploy |
| Rules never fire | No logs (Step 10), or a CDB list is not declared |
| Dashboards empty | Index pattern is not `wazuh-alerts-*`, or no data |
| Active Response never blocks | See Step 7, or `PFSENSE_HOST` is wrong |
| Blocks gone after reboot | Expected: runtime table entries are not persisted |

