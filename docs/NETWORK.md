# Network topology (tested lab)

This is the tested reference layout: three VLANs behind pfSense, with the attacker
reaching the target **only through pfSense** so the firewall can block it. The IPs
below are the lab values; use them as examples and adapt to your environment.

> Credentials are intentionally omitted from this document.

## VLANs

| VLAN | Role | Subnet | pfSense interface | Hosts |
|------|------|--------|-------------------|-------|
| 10 | Management / WAN uplink | `192.168.10.0/24` | WAN `192.168.10.109` | ESXi `.3`, operator `.116`, attacker `.104` |
| 20 | Target / DMZ | `192.168.20.0/24` | behind WAN NAT | demo app `192.168.20.198` |
| 30 | SOC / internal | `192.168.30.0/24` | LAN `192.168.30.1` | Wazuh manager `192.168.30.10` |

## Hosts

| Host | IP | Role |
|------|----|------|
| ESXi 7.0.3 | `192.168.10.3` | Hypervisor hosting the lab VMs (management UI + SOAP) |
| Operator | `192.168.10.116` | Admin workstation (reaches VMs via ESXi guest operations) |
| pfSense | WAN `192.168.10.109` / LAN `192.168.30.1` | Edge firewall; NAT `:80` to the demo app; runs `WZ_BLOCK` |
| Attacker (parrot) | `192.168.10.104` | Attack source (demo uses secondary `192.168.10.244`) |
| Demo app (mint-end) | `192.168.20.198` | Target web application |
| Wazuh manager (mint-wazuh) | `192.168.30.10` | Manager + indexer + dashboard; runs Active Response |

## Diagram

```mermaid
flowchart TB
  OP["Operator<br/>192.168.10.116"] -->|"ESXi SOAP :443"| ESXI["ESXi 7.0.3<br/>192.168.10.3"]

  subgraph VLAN10["VLAN 10 - Management / WAN - 192.168.10.0/24"]
    PFW["pfSense WAN<br/>192.168.10.109"]
    ATK["Attacker (parrot)<br/>192.168.10.104"]
  end

  subgraph VLAN20["VLAN 20 - Target / DMZ - 192.168.20.0/24"]
    APP["Demo app (mint-end)<br/>192.168.20.198"]
  end

  subgraph VLAN30["VLAN 30 - SOC - 192.168.30.0/24"]
    PFL["pfSense LAN<br/>192.168.30.1"]
    WZ["Wazuh manager (mint-wazuh)<br/>192.168.30.10"]
  end

  ESXI --- PFW
  ESXI --- APP
  ESXI --- WZ

  ATK -->|"HTTP :80"| PFW
  PFW -->|"NAT :80"| APP
  PFW --- PFL
  PFL --- APP
  PFL --- WZ
  WZ -.->|"SSH :22 - Active Response"| PFL
  PFW -.->|"syslog 514 / agent 1514-1515"| WZ
```

## Data flows

| Flow | From | To | Port | Purpose |
|------|------|----|------|---------|
| Management | Operator `192.168.10.116` | ESXi `192.168.10.3` | 443 (SOAP) | Power/exec VMs via guest operations |
| Attack | Attacker `192.168.10.104` | pfSense WAN `192.168.10.109` | 80 | Requests NAT'd to the demo app |
| NAT | pfSense WAN `192.168.10.109` | Demo app `192.168.20.198` | 80 | WAN port-forward to the target |
| Auto-block | Wazuh `192.168.30.10` | pfSense LAN `192.168.30.1` | 22 (SSH) | Active Response adds/removes `WZ_BLOCK` entries |
| Logging | pfSense | Wazuh `192.168.30.10` | 514 UDP / 1514 | Firewall + IDS events to the manager |
| Enrollment | Endpoints | Wazuh `192.168.30.10` | 1515 | Agent registration |
| UI / API | Admin | Wazuh `192.168.30.10` | 443 / 55000 | Dashboard and API |

## Why the attacker must traverse pfSense

The auto-block adds an attacker IP to a pfSense pf table (`WZ_BLOCK`) and a floating
rule drops that source. If attack traffic does not pass pfSense, it cannot be
blocked. Expose the target through a pfSense WAN port-forward, as above.

## Adopting to your own ranges

Replace the `10.10.x` example with your VLANs. The kit reads the pfSense target
from `/var/ossec/etc/soc-kit.env` (`PFSENSE_HOST`).

| VLAN | Subnet | pfSense interface / IP | Key host |
|------|--------|------------------------|----------|
| Endpoint | `10.10.10.0/24` | OPT1 `10.10.10.1` | victim app `10.10.10.10` |
| SOC | `10.10.20.0/24` | OPT2 `10.10.20.1` | Wazuh `10.10.20.10` |
| Attacker | `10.10.30.0/24` | not routed by pfSense | attacker `10.10.30.50` |
| WAN | `203.0.113.0/24` | WAN `203.0.113.2` | upstream gateway `203.0.113.1` |

## Related

- [../SETUP-CHECKLIST.md](../SETUP-CHECKLIST.md)
- [REPRODUCIBLE-STEPS.md](REPRODUCIBLE-STEPS.md)
- [DEPLOYMENT-GUIDE.md](DEPLOYMENT-GUIDE.md)