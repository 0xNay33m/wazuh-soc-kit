# Wazuh SOC Kit — one-command, reproducible Wazuh + UKCD ruleset + pfSense auto-block

**What this is.** A reusable, idempotent kit that takes a *fresh* VM and turns it
into the same SOC you already run in the ESXi lab: Wazuh (manager + indexer +
dashboard) ➜ the **UK-Cyber-Defence/wazuh** ruleset (rules / decoders / CDB
lists) ➜ custom attack rules ➜ per-attack dashboards ➜ pfSense auto-block via
Wazuh Active Response. So you never hand-write the same rules on every rebuild.

Base ruleset: <https://github.com/UK-Cyber-Defence/wazuh> (MIT, targets Wazuh **4.14**, native `/var/ossec` layout).

---

## 1. Is the idea sound? (validation)

Yes. "Ruleset-as-code" is exactly how the UKCD repo is meant to be used, and the
reference lab proves the pattern end-to-end. Concretely verified there:

| Check | Result |
|---|---|
| ESXi `192.168.10.3` reachable | ✔ 7.0.3 build-19193900, UI + vim25 SOAP live |
| `root` SOAP login | ✔ session key issued, `ipAddress 192.168.10.116` |
| `mint-wazuh` VM | moref **5**, state **poweredOff** |
| `parrot` / `mint-end` | moref 6 / 7 |
| Lab subnet `192.168.30.0/24` from host | ✘ not routable (only ESXi:443 + pfWAN:80). Access path = ESXi **guest operations** |
| UKCD `deploy.sh` design | ✔ installs rules/decoders/lists, declares CDB lists, validates with `wazuh-analysisd -t`, auto-rollback |

**Design rules that make it safe & repeatable (adopted from UKCD):**
1. CDB lists must be declared in `ossec.conf` on **every** analysing node *before*
   rules that use them, or rules are silently dropped.
2. Deploy/validate/rollback as one unit; never leave a half-loaded ruleset.
3. `seed-lists/` (environment-maintained allowlists) are installed only if absent.

**Two caveats worth knowing**
- Upstream `wazuh/wazuh-docker` `main` moved to **5.1.0** with a new
  `/var/wazuh-manager` layout. This kit **pins 4.14** so the UKCD 4.14 ruleset and
  its native `deploy.sh` stay compatible.
- Rule IDs: UKCD uses 2xxxxx..23xxxx — keep your custom rules in the
  **100000-109999** range to avoid collisions (this kit does).

---

## 2. Layout

```
wazuh-soc-kit/
├─ README.md · LICENSE · .gitignore · .gitattributes
├─ deploy-wazuh-soc.sh             # MASTER: fresh VM -> full SOC (auto-detects docker|native)
├─ SETUP-CHECKLIST.txt             # printable, sequential END-TO-END tick-list
├─ install/                        # Wazuh 4.14 installers (native all-in-one / docker single-node)
├─ ruleset/                        # UKCD deployers + custom rules / decoders / CDB list
├─ active-response/                # pfsense-block.py + ossec.conf snippet
├─ pfsense/                        # pfSense helpers + README
├─ dashboards/                     # dashboard builder + importer
├─ scripts/                        # test-wazuh-soc.sh + esxi-guestops.ps1
├─ attacks/                        # attack_sim.sh (narrated attack simulator)
└─ docs/                           # documentation
   ├─ README.md                    # docs index
   ├─ DEPLOYMENT-GUIDE.md
   ├─ REPRODUCIBLE-STEPS.md
   └─ ATTACK-VISUALIZATIONS.md
```

---

## 3. Quick start

On a fresh Ubuntu 22.04 VM (your `mint-wazuh` rebuild target):

```bash
# native all-in-one (recommended for parity with the lab)
sudo ./deploy-wazuh-soc.sh --mode native --install
# or the fast disposable lab (docker, host-mounted ruleset)
sudo ./deploy-wazuh-soc.sh --mode docker --install
```

Add `--with-pfsense-setup` to any run to have the kit create the
Active-Response SSH key + `soc-kit.env` and print the exact pfSense-side steps:

```bash
sudo ./deploy-wazuh-soc.sh --mode native --with-pfsense-setup
```

Then point pfSense at Wazuh (`docs/REPRODUCIBLE-STEPS.md` §5) and verify:

```bash
sudo ./scripts/test-wazuh-soc.sh
```

Everything is idempotent — re-running only applies what changed.

See **`docs/REPRODUCIBLE-STEPS.md`** for the full step-by-step and
**`docs/ATTACK-VISUALIZATIONS.md`** for the dashboards.

---

## 4. Documentation

- **`SETUP-CHECKLIST.txt`** — printable, sequential END-TO-END checklist (start here).
- **`docs/README.md`** — documentation index.
- `pfsense/README.md` — pfSense setup (prose).
- `docs/DEPLOYMENT-GUIDE.md` — deploy by environment type.
- `docs/REPRODUCIBLE-STEPS.md` — full reproducible walk-through.

## 5. License

MIT — see [`LICENSE`](LICENSE). The base ruleset
([UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh)), fetched at
deploy time, is also MIT.
