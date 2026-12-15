#!/usr/bin/env python3
"""
SOC kit Active Response: block/unblock an attacker's source IP on pfSense.

Wazuh invokes this on the manager (active response, location=server) with a JSON
alert on stdin. We extract data.srcip, refuse to touch protected networks, do the
Wazuh 4.x stateful `check_keys` handshake, then SSH to pfSense and call the PHP
helper that runs `pfctl -t WZ_BLOCK -T add|delete <ip>`.

Overridable via /var/ossec/etc/soc-kit.env (simple KEY=VALUE lines):
    PFSENSE_HOST, PFSENSE_SSH_KEY, PFSENSE_REMOTE_CMD, SAFE_IPS, SAFE_NETS
"""
import ipaddress
import json
import os
import subprocess
import sys
import time

LOG_FILE = "/var/ossec/logs/active-responses.log"
ENV_FILE = "/var/ossec/etc/soc-kit.env"

DEFAULTS = {
    "PFSENSE_HOST": "root@192.168.30.1",
    "PFSENSE_SSH_KEY": "/var/ossec/etc/pfsense_ar_key",
    "PFSENSE_REMOTE_CMD": "/usr/local/bin/wazuh_pf_block.php",
    "SAFE_IPS": "127.0.0.1,0.0.0.0,192.168.10.1,192.168.10.3,192.168.10.109,192.168.10.116",
    "SAFE_NETS": "192.168.20.0/24,192.168.30.0/24",
}


def load_cfg() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(ENV_FILE, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                cfg[key.strip()] = val.strip().strip('"')
    except FileNotFoundError:
        pass
    return cfg


CFG = load_cfg()
SAFE_IPS = {x.strip() for x in CFG["SAFE_IPS"].split(",") if x.strip()}
SAFE_NETS = []
for net in CFG["SAFE_NETS"].split(","):
    net = net.strip()
    if net:
        try:
            SAFE_NETS.append(ipaddress.ip_network(net))
        except ValueError:
            pass


def log_ar(msg: str) -> None:
    ts = time.strftime("%Y/%m/%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"{ts} pfsense-block.py: {msg}\n")
    except OSError:
        pass


def is_safe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.version != 4 or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return True
        if ip_str in SAFE_IPS:
            return True
        return any(ip in net for net in SAFE_NETS)
    except ValueError:
        return True


def extract_srcip(msg_obj: dict) -> str:
    alert = msg_obj.get("parameters", {}).get("alert", {})
    data = alert.get("data", {})
    return str(data.get("srcip") or alert.get("srcip") or "").strip()


def run_pfsense(action: str, srcip: str) -> int:
    cmd = [
        "/usr/bin/ssh", "-i", CFG["PFSENSE_SSH_KEY"],
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=/var/ossec/etc/pfsense_known_hosts",
        "-o", "ConnectTimeout=5",
        CFG["PFSENSE_HOST"],
        f"/usr/local/bin/php -f {CFG['PFSENSE_REMOTE_CMD']} {action} {srcip}",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        log_ar(f"SSH {action} {srcip} timed out")
        return 1
    log_ar(f"SSH {action} {srcip} rc={res.returncode} "
           f"out='{(res.stdout or '').strip()}' err='{(res.stderr or '').strip()}'")
    return res.returncode


def main() -> int:
    raw = sys.stdin.readline()
    if not raw:
        return 1
    try:
        msg = json.loads(raw)
    except ValueError as exc:
        log_ar(f"invalid stdin JSON: {exc}")
        return 1

    command = msg.get("command", "")
    srcip = extract_srcip(msg)
    if not srcip:
        log_ar(f"no srcip for command={command}")
        return 0
    if is_safe_ip(srcip):
        log_ar(f"skipped protected/invalid IP {srcip} (command={command})")
        return 0

    if command == "add":
        check = {
            "version": 1,
            "origin": {"name": "pfsense-block", "module": "pfsense-block"},
            "command": "check_keys",
            "parameters": {"keys": [srcip]},
        }
        sys.stdout.write(json.dumps(check) + "\n")
        sys.stdout.flush()
        resp_raw = sys.stdin.readline()
        if not resp_raw:
            return 1
        try:
            resp = json.loads(resp_raw)
        except ValueError:
            return 1
        if resp.get("command") != "continue":
            log_ar(f"aborted add {srcip}: execd replied {resp.get('command')}")
            return 0
        return 0 if run_pfsense("add", srcip) == 0 else 1

    if command == "delete":
        return 0 if run_pfsense("delete", srcip) == 0 else 1

    log_ar(f"unknown command: {command}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
