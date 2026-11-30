#!/usr/bin/env python3
"""Analyze synthetic OT network events and write a human-review alert CSV."""

import argparse
import csv
import json
from pathlib import Path

FIELDS = [
    "event_id",
    "timestamp",
    "rule_id",
    "severity",
    "src_ip",
    "dst_ip",
    "protocol",
    "reason",
    "recommended_action",
]


def read_csv(path):
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def make_alert(event, rule_id, severity, reason, action):
    return {
        "event_id": event.get("event_id", ""),
        "timestamp": event.get("timestamp", ""),
        "rule_id": rule_id,
        "severity": severity,
        "src_ip": event.get("src_ip", ""),
        "dst_ip": event.get("dst_ip", ""),
        "protocol": event.get("protocol", ""),
        "reason": reason,
        "recommended_action": action,
    }


def analyze(events, assets, policy):
    known_ips = {asset["ip"].strip() for asset in assets if asset.get("ip", "").strip()}
    approved_writers = set(policy.get("approved_modbus_writers", []))
    approved_it_to_ot = {
        (item["src_ip"], item["dst_ip"], item["protocol"].upper(), str(item["dst_port"]))
        for item in policy.get("allowed_it_to_ot_flows", [])
    }
    alerts = []

    for event in events:
        src_ip = event.get("src_ip", "").strip()
        dst_ip = event.get("dst_ip", "").strip()
        src_zone = event.get("src_zone", "").strip().upper()
        dst_zone = event.get("dst_zone", "").strip().upper()
        protocol = event.get("protocol", "").strip().upper()
        dst_port = str(event.get("dst_port", "")).strip()
        action = event.get("action", "").strip().lower()

        if src_zone == "OT" and src_ip and src_ip not in known_ips:
            alerts.append(make_alert(
                event,
                "OT-001",
                "medium",
                "Source device is observed in the OT zone but is missing from the asset inventory.",
                "Confirm the device and owner with operations; update the inventory or investigate the connection.",
            ))

        flow = (src_ip, dst_ip, protocol, dst_port)
        if src_zone == "IT" and dst_zone == "OT" and flow not in approved_it_to_ot:
            alerts.append(make_alert(
                event,
                "OT-002",
                "high",
                "IT-to-OT flow does not match an explicitly approved flow in the policy file.",
                "Validate the business need with operations and restrict or document the path as appropriate.",
            ))

        if protocol in {"MODBUS", "MODBUS/TCP"} and action in {"write", "write_single_register", "write_multiple_registers"} and src_ip not in approved_writers:
            alerts.append(make_alert(
                event,
                "OT-003",
                "high",
                "Modbus write event came from a source not listed as an approved engineering workstation.",
                "Confirm whether an authorized maintenance change is underway; preserve logs and investigate the source.",
            ))

    return alerts


def write_alerts(alerts, output_path):
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(alerts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, help="Path to synthetic event CSV")
    parser.add_argument("--assets", required=True, help="Path to OT asset inventory CSV")
    parser.add_argument("--policy", required=True, help="Path to JSON detection policy")
    parser.add_argument("--output", required=True, help="Destination alert CSV")
    args = parser.parse_args()

    with Path(args.policy).open(encoding="utf-8") as handle:
        policy = json.load(handle)
    alerts = analyze(read_csv(args.events), read_csv(args.assets), policy)
    write_alerts(alerts, args.output)
    print(f"Wrote {len(alerts)} alert(s) to {args.output}")


if __name__ == "__main__":
    main()
