# pfSense logs → Wazuh: decoding

Why a fresh pfSense deployment often needs decoders, and how the kit removes that
manual step.

## The pipeline

Wazuh decodes a raw line into **fields**, then rules match on those fields:

```
raw log  --(decoder)-->  fields (action, srcip, dstip, srcport, dstport, ...)  --(rule)-->  alert
```

If no decoder matches a line, no rule built on those fields can fire. That is why
"Wazuh does not recognise the logs" until a decoder exists.

## Why it happens with pfSense

pfSense sends firewall events as **`filterlog`** lines - a comma-separated value
format whose layout varies by pfSense version, interface and IP version:

```
filterlog: <rule>,<subrule>,<anchor>,<tracker>,<iface>,<reason>,<action>,
  <direction>,<ipver>, ... ,<srcip>,<dstip>[,<srcport>,<dstport>, ...]
```

The stock Wazuh pfSense decoder is written for one shape; a given deployment can
produce a slightly different one, so decoding silently fails until a decoder that
matches the **actual bytes** is added.

## The fix: decoders as code (automated)

The kit ships a pfSense decoder file and installs it on every deploy, so a fresh
installation decodes without manual work:

- Source: `ruleset/custom/pfsense_decoders.xml`
- Installed by `ruleset/deploy-ruleset-native.sh` / `-docker.sh` as
  `/var/ossec/etc/decoders/910000-pfsense_decoders.xml`
- It is a **fallback**: stock decoders load first, so this file only handles lines
  the stock decoder misses (it cannot shadow a working decoder).

## Validate against your own logs

Decoders are format-specific, so always confirm against a real line:

```bash
# grab a raw filterlog line (from syslog capture or archives)
grep -m1 filterlog /var/ossec/logs/archives/archives.log > /tmp/pf.log

# test which decoder/rule matches and what fields are extracted
sudo /var/ossec/bin/wazuh-logtest < /tmp/pf.log
```

`wazuh-logtest` prints the decoder name and the parsed fields. If it reports
`No decoder matched`, or a field is wrong, adjust the regex in
`pfsense_decoders.xml` (one decoder per IP version / protocol) and re-test. If
your `filterlog` layout differs from the shipped one, tweaking the regex is a
one-line change.

## Capture the whole structure once

To build decoders for several log types (filterlog, Suricata, dhcpd, ...):

1. Keep raw events available (`archives.log`, or enable JSON archiving).
2. Collect one sample of each log type from pfSense.
3. Run each through `wazuh-logtest`.
4. Add one decoder per shape to `ruleset/custom/pfsense_decoders.xml`.
5. Re-run the deploy (idempotent) and `scripts/test-wazuh-soc.sh`.

## Alternatives

- **Suricata EVE (JSON)** - pfSense's Suricata package can emit `eve.json`; Wazuh's
  JSON decoder handles it without custom regex, so it is the most version-stable
  source of IDS detections.
- **Wazuh pfSense agent** - `Services > Wazuh agent` on pfSense forwards events to
  the manager; decoding still happens on the manager, so the decoder dependency is
  unchanged.

## Why the fallback is safe

Wazuh tries decoders in order and uses the first match. Stock decoders load before
the `9xxxxx` custom ones, so adding `910000-pfsense_decoders.xml` cannot override a
working stock decoder - it only adds coverage for the misses.

## Related

- [../ruleset/custom/pfsense_decoders.xml](../ruleset/custom/pfsense_decoders.xml)
- [NETWORK.md](NETWORK.md)
- [REPRODUCIBLE-STEPS.md](REPRODUCIBLE-STEPS.md)
## Receiving pfSense syslog on the manager (so Discover shows filterlog)

By default the manager only accepts Wazuh-agent traffic (1514) and does not archive
raw events. To receive pfSense firewall logs and search `filterlog` in Discover:

1. Manager `ossec.conf`: add a syslog listener and enable JSON archiving:
   `<remote><connection>syslog</connection><port>514</port><protocol>udp</protocol><allowed-ips>192.168.40.0/24</allowed-ips></remote>`
   and set `<logall_json>yes</logall_json>`, then restart `wazuh-manager`.
   (`deploy-ruleset-native.sh` now does this automatically.)
2. pfSense: **Status > System Logs > Settings > Remote Logging** -> enable, server
   `<manager-ip>:514` UDP, tick Firewall (+ System) logs.
3. Discover: select the index pattern **`wazuh-archives-*`** (raw events) and search
   `filterlog`. Blocked traffic from non-allowlisted IPs also alerts in `wazuh-alerts-*`
   (the `wz_allowlist` CDB suppresses mgmt/operator IPs like 192.168.10.116).

Our decoder `pfsense-filterlog-ipv4` + rules `190103`/`190100` handle these events.