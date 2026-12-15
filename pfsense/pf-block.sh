#!/bin/sh
# pf-block.sh - manage the Wazuh auto-block pf table on pfSense.
# Runs ON pfSense (FreeBSD) as root. Deploy to /root/pf-block.sh (chmod 700).
# The pf table name equals the firewall-alias name (Firewall > Aliases).
# Verify with: pfctl -s Tables | grep -i WZ_BLOCK
TABLE="WZ_BLOCK"
usage() { echo "usage: $0 add|delete|list|flush [ip]"; exit 1; }
[ -z "$1" ] && usage
CMD="$1"; IP="$2"
case "$CMD" in
    add)    [ -z "$IP" ] && usage; pfctl -t "$TABLE" -T add "$IP"    && echo "blocked $IP" ;;
    delete) [ -z "$IP" ] && usage; pfctl -t "$TABLE" -T delete "$IP" && echo "unblocked $IP" ;;
    list)   pfctl -t "$TABLE" -T show ;;
    flush)  pfctl -t "$TABLE" -T flush && echo "table $TABLE flushed" ;;
    *)      usage ;;
esac
