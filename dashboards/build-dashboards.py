#!/usr/bin/env python3
"""
build-dashboards.py - emit OpenSearch-Dashboards (Wazuh 4.x) saved objects as
NDJSON: clear, time-oriented attack views + a combined dashboard, all bound to
the `wazuh-alerts-*` index pattern. Does NOT import/overwrite the index pattern.

Usage: python3 build-dashboards.py > wazuh-attack-dashboards.ndjson
       python3 build-dashboards.py --index-pattern 'wazuh-alerts-4.x-*'
"""
import argparse
import json
import sys

TS = "2026-01-01T00:00:00.000Z"
SSREF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def so(otype, oid, attributes, references=None, migration=None):
    return {"attributes": attributes, "id": oid, "migrationVersion": migration or {},
            "references": references or [], "type": otype, "updated_at": TS, "version": "1"}


def search_source():
    return {"query": {"query": "", "language": "kuery"}, "filter": [], "indexRefName": SSREF}


def vis(oid, title, vtype, aggs, params):
    return so("visualization", oid, {
        "title": title,
        "visState": json.dumps({"title": title, "type": vtype, "aggs": aggs,
                                "params": params, "listeners": {}}),
        "uiStateJSON": "{}", "description": "", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source())},
    }, references=[{"name": SSREF, "type": "index-pattern", "id": IP}],
       migration={"visualization": "7.10.0"})


def saved_search(oid, title, columns):
    return so("search", oid, {
        "title": title, "description": "", "hits": 0,
        "columns": columns, "sort": [["timestamp", "desc"]], "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source())},
    }, references=[{"name": SSREF, "type": "index-pattern", "id": IP}],
       migration={"search": "7.9.0"})


def count_metric():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alerts"}}


def terms(field, schema="bucket", size=10, aid="2"):
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "order": "desc", "orderBy": "1", "size": size,
                       "otherBucket": False, "otherBucketLabel": "Other",
                       "missingBucket": False, "missingBucketLabel": "Missing"}}


def date_hist(aid="2"):
    return {"id": aid, "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": "timestamp", "interval": "auto", "customInterval": "1h",
                       "min_doc_count": 1, "extended_bounds": {}}}


TABLE_PARAMS = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None}, "showTotal": False,
                "totalFunc": "sum", "percentageCol": ""}
PIE_PARAMS = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
              "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "visType": "table"}}
AREA_PARAMS = {
    "type": "area", "grid": {"categoryLines": False},
    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                      "style": {}, "scale": {"type": "linear"}, "labels": {"show": True, "truncate": 100}, "title": {}}],
    "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True,
                   "style": {}, "scale": {"type": "linear", "mode": "normal"},
                   "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": "Alerts"}}],
    "seriesParams": [{"show": True, "type": "area", "mode": "stacked", "data": {"label": "Alerts", "id": "1"},
                      "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "showCircles": True}],
    "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False}

ap = argparse.ArgumentParser()
ap.add_argument("--index-pattern", default="wazuh-alerts-*")
args = ap.parse_args()
IP = args.index_pattern

objs = []

# ---- visualizations (clear headings) ----
objs.append(vis("socviz-timeline", "Attack Timeline - all Wazuh alerts over time",
                "area", [count_metric(), date_hist()], AREA_PARAMS))
objs.append(vis("socviz-typetimeline", "Attack Types over Time (stacked) - when each attack happened",
                "area", [count_metric(), date_hist(), terms("rule.description", "group", 8, "3")], AREA_PARAMS))
objs.append(vis("socviz-srcip", "Top Attacker Source IPs (data.srcip)", "table",
                [count_metric(), terms("data.srcip")], TABLE_PARAMS))
objs.append(vis("socviz-attacktypes", "Attack Types - what was detected (rule.description)", "table",
                [count_metric(), terms("rule.description")], TABLE_PARAMS))
objs.append(vis("socviz-mitre", "MITRE ATT&CK Techniques (TTPs) - e.g. T1078 Valid Accounts (logins), T1548 Sudo, T1190 Exploit", "table",
                [count_metric(), terms("rule.mitre.technique", "bucket", 15)], TABLE_PARAMS))
objs.append(vis("socviz-severity", "Alerts by Severity (rule.level)", "pie",
                [count_metric(), terms("rule.level", "segment", 12)], PIE_PARAMS))
objs.append(vis("socviz-agent", "Detections by Agent (agent.name - the monitored host)", "table",
                [count_metric(), terms("agent.name")], TABLE_PARAMS))

# ---- saved search: recent attacks with time ----
objs.append(saved_search("soc-recent-attacks",
                         "Recent Attacks (latest first) - time | level | rule | source IP | agent",
                         ["rule.level", "rule.description", "data.srcip", "agent.name"]))
# ---- dashboard (panelsJSON MUST be an array of panels with panelRefName) ----
panels = [
    ("socviz-timeline",     "visualization", "Attack Timeline - all alerts over time",                        0,  0, 48, 12),
    ("socviz-typetimeline", "visualization", "Attack Types over Time (when each attack happened)",            0, 12, 48, 14),
    ("soc-recent-attacks",  "search",        "Recent Attacks (latest first) - time | level | rule | source IP | agent", 0, 26, 48, 18),
    ("socviz-severity",     "visualization", "Severity Distribution (rule.level)",                            0, 44, 16, 14),
    ("socviz-srcip",        "visualization", "Top Attacker Source IPs (data.srcip)",                         16, 44, 16, 14),
    ("socviz-attacktypes",  "visualization", "Attack Types - what was detected (rule.description)",          32, 44, 16, 14),
    ("socviz-mitre",        "visualization", "MITRE ATT&CK Techniques (TTPs) - T1078 Valid Accounts = logins, T1548 Sudo, T1190 Exploit", 0, 58, 24, 15),
    ("socviz-agent",        "visualization", "Detections by Agent (the monitored host)",                     24, 58, 24, 14),
]
panels_arr = []
refs = []
for i, (pid, ptype, title, x, y, w, h) in enumerate(panels, start=1):
    ref = "panel_%d" % i
    panels_arr.append({
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
        "version": "7.10.0",
        "panelIndex": str(i),
        "embeddableConfig": {"title": title},
        "panelRefName": ref,
    })
    refs.append({"name": ref, "type": ptype, "id": pid})

objs.append(so("dashboard", "soc-kit-dashboard", {
    "title": "Wazuh SOC - Attack Overview",
    "hits": 0,
    "description": "Time-oriented attack views: timeline, attack types over time, recent attacks, severity, top source IPs, MITRE, agents (wazuh-soc-kit)",
    "panelsJSON": json.dumps(panels_arr),
    "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
    "version": 1,
    "timeRestore": True,
    "timeFrom": "now-24h",
    "timeTo": "now",
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
        {"query": {"query": "", "language": "kuery"}, "filter": []})},
}, references=refs, migration={"dashboard": "7.9.0"}))

for o in objs:
    sys.stdout.write(json.dumps(o) + "\n")