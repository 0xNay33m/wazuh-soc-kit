# Wazuh SOC Kit

![Wazuh](https://img.shields.io/badge/Wazuh-4.14-00A3E0?logo=wazuh&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Ubuntu%2022.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Python](https://img.shields.io/badge/python-3.x-3776AB?logo=python&logoColor=white)
![pfSense](https://img.shields.io/badge/pfSense-2.6%2B-1E4C8A)
![License](https://img.shields.io/badge/license-MIT-green)

A reproducible, idempotent kit that turns a fresh Ubuntu VM into a complete
**Wazuh SOC** with automated perimeter blocking on pfSense.

## Contents

- [Overview](#overview)
- [Key features](#key-features)
- [Network topology](#network-topology)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Command-line options](#command-line-options)
- [How it works](#how-it-works)
- [Repository layout](#repository-layout)
- [Notes](#notes)
- [Documentation](#documentation)
- [License](#license)

## Overview

A single command installs and configures:

- **Wazuh 4.14** - manager, indexer and dashboard
- The **UK-Cyber-Defence** ruleset (rules, decoders, CDB lists)
- Custom detections - web attacks (SQLi / XSS / traversal / injection), SSH brute
  force, IDS and pfSense firewall events
- **pfSense Active Response** - automatically blocks attacker IPs at the firewall
- Attack dashboards for the Wazuh Dashboard

Deployment is idempotent: re-running applies only what changed.

## Key features

| Capability | Description |
|------------|-------------|
| Detection content | UK-Cyber-Defence ruleset plus custom web, SSH, IDS and pfSense rules |
| Active response | Automatically blocks attacker IPs on pfSense (`WZ_BLOCK`), time-boxed |
| Visibility | Attack overview dashboard bound to `wazuh-alerts-*` |
| Safety rails | CDB allowlist, protected-network guards, config validation with rollback |
| Delivery | One idempotent command; native all-in-one or Docker |

## Network topology

Tested three-VLAN lab: the attacker reaches the target only through pfSense, so the
firewall can block it. Full detail in **[docs/NETWORK.md](docs/NETWORK.md)**.

```mermaid
flowchart TB
  OP["Operator<br/>192.168.10.116"] -->|"ESXi SOAP :443"| ESXI["ESXi 7.0.3<br/>192.168.10.3"]
  ATK["Attacker (parrot)<br/>192.168.10.104"] -->|"HTTP :80"| PFW["pfSense WAN<br/>192.168.10.109"]
  PFW -->|"NAT :80"| APP["Demo app<br/>192.168.20.198"]
  PFW ---|"LAN 192.168.30.1"| WZ["Wazuh manager<br/>192.168.30.10"]
  WZ -.->|"SSH :22 - Active Response"| PFW
```

| VLAN | Subnet | Hosts |
|------|--------|-------|
| 10 - Management / WAN | `192.168.10.0/24` | ESXi `.3` · operator `.116` · pfSense WAN `.109` · attacker `.104` |
| 20 - Target / DMZ | `192.168.20.0/24` | demo app `.198` |
| 30 - SOC | `192.168.30.0/24` | pfSense LAN `.1` · Wazuh manager `.10` |

## Requirements

- Ubuntu 22.04 / 24.04, 4+ vCPU, 8 GB RAM (4 GB minimum), ~100 GB disk
- Root access and internet connectivity (packages and the ruleset clone)
- `git`
- A pfSense firewall for the auto-block feature

## Quick start

```bash
git clone https://github.com/0xNay33m/wazuh-soc-kit.git && cd wazuh-soc-kit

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
└─ docs/                        # guides (network, deployment, steps, dashboards)
```

## Notes

- Wazuh is pinned to **4.14** for compatibility with the UKCD ruleset and the
  native `/var/ossec` layout.
- Keep custom rule IDs within **100000-109999** to avoid collisions with UKCD
  (200000-23xxxx).
- Environment-specific values (IPs, keys) belong in `/var/ossec/etc/soc-kit.env`.

## Documentation

- [SETUP-CHECKLIST.md](SETUP-CHECKLIST.md) - printable end-to-end checklist
- [docs/NETWORK.md](docs/NETWORK.md) - tested network topology and diagram
- [docs/PFSENSE-LOGS.md](docs/PFSENSE-LOGS.md) - pfSense log decoding
- [docs/](docs/README.md) - deployment guide, reproducible steps, dashboards
- [pfsense/README.md](pfsense/README.md) - pfSense setup

## License

MIT. See [LICENSE](LICENSE). The base ruleset
[UK-Cyber-Defence/wazuh](https://github.com/UK-Cyber-Defence/wazuh) is also MIT.
