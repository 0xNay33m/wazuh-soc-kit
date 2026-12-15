# pfSense setup — Wazuh auto-block (one-time)

This folder is the **pfSense side** of the SOC kit's automatic attacker blocking.
Do these steps **once per pfSense firewall**. After that, the Wazuh manager adds
and removes attacker IPs automatically through Active Response — no GUI clicks
per attack.

```
Wazuh alert (attacker srcip)
   -> active-response/pfsense-block.py   (on the manager, location=server)
      -> ssh -i /var/ossec/etc/pfsense_ar_key root@<pfsense>
         -> php -f /usr/local/bin/wazuh_pf_block.php add|delete <ip>
            -> pfctl -t WZ_BLOCK -T add|delete <ip>
               -> the floating BLOCK rule drops that source instantly
```

Why it works: a pfSense **Alias is backed by a pf table**. A firewall rule that
matches the alias blocks *anything* present in the table, immediately and with no
config reload — so the SOC can add/remove IPs at runtime.

## Files in this folder

| File | Runs on | Installed path | Mode |
|------|---------|----------------|------|
| `README.md` | — | this document | — |
| `wazuh_pf_block.php` | pfSense | `/usr/local/bin/wazuh_pf_block.php` | `755` |
| `pf-block.sh` | pfSense | `/root/pf-block.sh` | `700` |

The **Wazuh side** (the AR script `pfsense-block.py` and the SSH key) lives in
`../active-response/` and is installed by the root script,
`deploy-wazuh-soc.sh --with-pfsense-setup`. You do not copy those onto pfSense.

## Addresses (edit for your environment)

| Thing | Kit default | Notes |
|-------|-------------|-------|
| pfSense LAN — what the manager SSHes to | `192.168.30.1` | override `PFSENSE_HOST` in `/var/ossec/etc/soc-kit.env` |
| pfSense WAN | `192.168.10.109` | only `:80` NAT'd in the lab |
| pf table / alias name | `WZ_BLOCK` | must match the helper + the AR |
| Wazuh manager | `192.168.30.10` | runs the Active Response |

These three strings **must match** between the two ends or blocking silently
fails: the pf table/alias name (`WZ_BLOCK`), the helper path
(`/usr/local/bin/wazuh_pf_block.php`), and the manager's AR key
(`/var/ossec/etc/pfsense_ar_key`).

---

## Part 1 — Enable SSH + root login

1. **GUI ▸ System ▸ Advanced ▸ Admin Access**: tick **Enable Secure Shell (sshd)**.
2. Set a **root password** (needed before key login works). Easiest way:
   - `ssh admin@192.168.30.1`, then choose the console menu option to get a
     **shell** (option **8**), and run `passwd root`.
   - Or GUI ▸ Diagnostics ▸ Command Prompt and run `passwd root`.
3. Confirm `/etc/ssh/sshd_config` contains **`PermitRootLogin yes`** (pfSense sets
   this once root has a password). If you changed it, restart SSH:
   Services ▸ SSH ▸ Restart (or `sh -c '/etc/rc.restart_ssh.sh'`).

> pfSense **refuses root SSH *password* login**. That is fine — the manager logs
> in with a **key** (Part 5). Passwords are only used at the console/GUI.

---

## Part 2 — Create the `WZ_BLOCK` alias

GUI ▸ **Firewall ▸ Aliases ▸ Add**:

| Field | Value |
|-------|-------|
| Name | `WZ_BLOCK` |
| Type | `Host(s)` |
| IP or FQDN (IP address) | `198.51.100.254` (a harmless placeholder, so the table exists) |
| Description | `Wazuh auto-block` |

Save/Apply. Verify the pf table now exists:

```sh
pfctl -s Tables | grep -i WZ_BLOCK
```

## Part 3 — Add the floating block rule

GUI ▸ **Firewall ▸ Rules ▸ Floating ▸ Add**:

| Field | Value |
|-------|-------|
| Action | `Block` |
| Interface | `WAN`, `LAN` |
| Direction | `any` |
| Protocol | `any` |
| Source | `Single host or alias` → `WZ_BLOCK` |
| Destination | `any` |
| Log | **on** (keeps blocked traffic visible in the SOC dashboard) |
| Description | `Wazuh auto-block` |

Save/Apply, then **drag it to the top** of the Floating tab (and make sure
**quick** is on) so nothing above it can bypass the block.

Verify (expect `3` — one rule per interface):

```sh
pfctl -sr | grep -c WZ_BLOCK
```

## Part 4 — Install the helpers on pfSense

Copy the two files from this folder to pfSense, then run (as root):

```sh
install -m 700 pf-block.sh        /root/pf-block.sh
install -m 755 wazuh_pf_block.php /usr/local/bin/wazuh_pf_block.php

/root/pf-block.sh list          # should print only the placeholder 198.51.100.254
```

If you cannot `scp` onto the box, open the files in a text editor and paste them
into **GUI ▸ Diagnostics ▸ Command Prompt** (root) instead.

- `wazuh_pf_block.php` is what the **manager** calls over SSH
  (`php -f /usr/local/bin/wazuh_pf_block.php add|delete <ip>`).
- `pf-block.sh` is for **manual** use: `add | delete | list | flush`.

## Part 5 — Authorize the manager's Active-Response SSH key

On the **Wazuh manager**, get the public key:

```bash
sudo cat /var/ossec/etc/pfsense_ar_key.pub
```

(If the file is missing, create it with
`sudo ../deploy-wazuh-soc.sh --mode native --with-pfsense-setup`,
which also prints this key for you.)

Then on pfSense, run in **GUI ▸ Diagnostics ▸ Command Prompt** (root shell —
paste the whole line):

```sh
mkdir -p /root/.ssh && chmod 700 /root/.ssh
printf '%s\n' '<paste the ssh-ed25519 ... key here>' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
```

> The GUI Command Prompt runs **`sh`**. The interactive pfSense **root shell is
> `tcsh`/`csh`**, so bash-isms like `$(...)` fail there — use the GUI Command
> Prompt, or wrap compound commands as `sh -c '...'`.

---

## Part 6 — Verify end-to-end

From the **manager** (this is the exact path the AR uses):

```bash
ssh -i /var/ossec/etc/pfsense_ar_key -o BatchMode=yes root@192.168.30.1 \
    '/usr/local/bin/php -f /usr/local/bin/wazuh_pf_block.php add 203.0.113.5'
# -> 1/1 addresses added.

ssh -i /var/ossec/etc/pfsense_ar_key -o BatchMode=yes root@192.168.30.1 'pfctl -t WZ_BLOCK -T show'
# -> includes 203.0.113.5

ssh -i /var/ossec/etc/pfsense_ar_key -o BatchMode=yes root@192.168.30.1 \
    '/usr/local/bin/php -f /usr/local/bin/wazuh_pf_block.php delete 203.0.113.5'
# -> 1/1 addresses deleted.
```

Then fire a synthetic Active Response alert on the manager (simulates a real
detection):

```bash
printf '%s\n%s\n' \
  '{"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"203.0.113.99"}}}}' \
  '{"command":"continue"}' | sudo python3 /var/ossec/active-response/bin/pfsense-block.py
# on pfSense:  pfctl -t WZ_BLOCK -T show  -> shows 203.0.113.99
```

Finally, from a lab VM, attack the demo app / brute-force SSH and watch the alert
fire and pfSense drop the source.

---

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `Permission denied (publickey…)` from the manager | the manager's `pfsense_ar_key.pub` is not in pfSense `/root/.ssh/authorized_keys` → redo Part 5 |
| `Connection timed out` on pfSense `:22` | repeated failed key logins tripped **sshguard**. Clear it: `pfctl -s Tables \| grep -i ssh` then `pfctl -t sshguard -T flush` |
| `pfctl: Table does not exist` | the `WZ_BLOCK` alias is missing → do Part 2 |
| Blocking does nothing though the table updates | the floating **Block** rule is missing or not at the top → do Part 3 |
| `php: command not found` / no output | helper not installed or not at `/usr/local/bin/wazuh_pf_block.php` → do Part 4 |
| Blocks vanish after reboot / filter reload | expected: runtime `pfctl -T add` entries are **not persisted** (time-boxed by design). The alias + placeholder still exist |
| Manager blocks the wrong address | add mgmt/SOC ranges to `SAFE_IPS` / `SAFE_NETS` in `/var/ossec/etc/soc-kit.env` |

## Optional — block inside pfSense itself (no Wazuh)

If you want the firewall to block offenders even when the SOC link is down, use
pfSense-native blocking: install the **Suricata** package and enable **Block
offenders** on the WAN interface (offenders go into a pf table for the block
time), or use **pfBlockerNG** for feed-based blocking. You can also point any
native tool at the same table, so both write to one blocklist:

```sh
pfctl -t WZ_BLOCK -T add 203.0.113.66
```

## Related docs

- `../SETUP-CHECKLIST.txt` — combined end-to-end checklist (manager + pfSense)
- `../docs/REPRODUCIBLE-STEPS.md` §3 — pfSense wiring (short form)
- `../active-response/pfsense-block.py` — the manager-side AR script (paths/env it uses)
