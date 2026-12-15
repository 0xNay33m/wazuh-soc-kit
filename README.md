# Wazuh SOC Kit

A reproducible, idempotent deployment kit that turns a fresh Ubuntu VM into a
complete **Wazuh SOC** with automated perimeter blocking on pfSense.

## Overview

A single command installs and configures:

- **Wazuh 4.14** - manager, indexer and dashboard
- The **UK-Cyber-Defence** ruleset (rules, decoders, CDB lists)
- Custom detections - web attacks (SQLi / XSS / traversal / injection), SSH brute
  force, IDS and pfSense firewall events
- **pfSense Active Response** - automatically blocks attacker IPs at the firewall
- Attack dashboards for the Wazuh Dashboard

Deployment is idempotent: re-running applies only what changed.

## Requirements

- Ubuntu 22.04 / 24.04, 4+ vCPU, 8 GB RAM (4 GB minimum), ~100 GB disk
- Root access and internet connectivity (packages and the ruleset clone)
- `git`
- A pfSense firewall for the auto-block feature

## Quick start

```bash
git clone <this-repo> wazuh-soc-kit && cd wazuh-soc-kit

# Native all-in-one (recommended)
sudo ./deploy-wazuh-soc.sh --mode native --install

# Disposable Docker lab
sudo ./deploy-wazuh-soc.sh --mode docker --install
```

Stage the pfSense Active-Response key and print the firewall-side steps:

```bash
sudo ./deploy-wazuh-soc.sh --mode native --with-pfsense-setup
```

Verify the deployment:

```bash
sudo ./scripts/test-wazuh-soc.sh
```

For the full end-to-end procedure, see **[SETUP-CHECKLIST.md](SETUP-CHECKLIST.md)**.

## Command-line options

| Option | Purpose |
|--------|---------|
| `--mode native\|docker` | Deployment target (auto-detected if omitted) |
| `--install` | Also install Wazuh 4.14 |
| `--with-pfsense-setup` | Create the Active-Response key, write `soc-kit.env`, print pfSense steps |
| `--skip-dashboards` | Skip the dashboard import |
| `--ukcd-ref <ref>` | UKCD ruleset git ref (default `main`) |
| `-y`, `--yes` | Non-interactive |

## How it works

1. Clones the UKCD ruleset and merges this kit's custom rules, decoders and CDB allowlist.
2. Declares the CDB lists (required before any rule that references them).
3. Installs the pfSense Active-Response script and appends its block to `ossec.conf`.
4. Validates the configuration with `wazuh-analysisd -t` and restarts the manager once.
5. Imports the dashboards and runs a self-test.

At runtime, a detection that carries `data.srcip` triggers `pfsense-block.py`,
which connects to pfSense over SSH and adds the source to the `WZ_BLOCK` table
through the helper script.

## Repository layout

```
wazuh-soc-kit/
├─ deploy-wazuh-soc.sh          # entry point: fresh VM -> full SOC
├─ SETUP-CHECKLIST.md           # printable end-to-end checklist
├─ install/                     # Wazuh 4.14 installers (native / docker)
├─ ruleset/                     # UKCD deployers + custom rules / decoders / CDB list
├─ active-response/             # pfsense-block.py + ossec.conf snippet
├─ pfsense/                     # pfSense helpers + setup guide
├─ dashboards/                  # dashboard builder + importer
├─ scripts/                     # self-test + ESXi helper
├─ attacks/                     # attack simulator
└─ docs/                        # guides (deployment, steps, dashboards)
```

## Notes

- Wazuh is pinned to **4.14** for compatibility with the UKCD ruleset and the
  native `/var/ossec` layout.
- Keep custom rule IDs within **100000-109999** to avoid collisions with UKCD
  (200000-23xxxx).
- Environment-specific values (IPs, keys) belong in `/var/ossec/etc/soc-kit.env`.

## Documentation

- [SETUP-CHECKLIST.md](SETUP-CHECKLIST.md) - printable end-to-end checklist
- [docs/](docs/README.md) - deployment guide, reproducible steps, dashboards
- [pfsense/README.md](pfsense/README.md) - pfSense setup

## License

MIT. See [LICENSE](LICENSE). The base ruleset
[UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh) is also MIT.
