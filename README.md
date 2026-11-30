# Warehouse Automation OT Security Monitoring Lab

A small, safe, offline lab that demonstrates OT asset visibility, network-event triage, and practical security response for a simulated warehouse automation environment. It uses synthetic CSV telemetry only. It does not connect to, scan, or send commands to real PLCs, HMIs, SCADA systems, or production networks.

## What it demonstrates

- Maintains a simple inventory of simulated OT assets.
- Flags an unlisted device observed in the OT zone.
- Flags unapproved IT-to-OT network flows.
- Flags Modbus write events from a source not listed as an approved engineering workstation.
- Produces a CSV alert report with a reason and suggested next step.
- Includes a basic network design and incident-response playbook.

## Project layout

```text
warehouse-ot-security-monitoring-lab/
├── config/
│   └── policy.json
├── data/
│   ├── assets.csv
│   └── sample_events.csv
├── docs/
│   ├── incident-playbook.md
│   └── network-design.md
├── reports/
│   └── .gitkeep
├── src/
│   └── analyze_events.py
├── .gitignore
├── LICENSE
└── README.md
```

## Requirements

- Python 3.9 or later
- No third-party Python packages

## Run the lab

From the project directory:

```bash
python3 src/analyze_events.py \
  --events data/sample_events.csv \
  --assets data/assets.csv \
  --policy config/policy.json \
  --output reports/alerts.csv
```

Open `reports/alerts.csv` to review the generated findings. The included data is fabricated for learning and should not be described as production monitoring.

## Detection logic

| Rule | What it flags | Example response |
|---|---|---|
| OT-001 | A source device in the OT zone that is missing from the asset inventory | Confirm whether the device is authorized and update the inventory if appropriate |
| OT-002 | A network flow from the IT zone into the OT zone that is not explicitly allowed | Validate the business need and restrict the path if it is not approved |
| OT-003 | A Modbus write from a source that is not an approved engineering workstation | Confirm the change with operations and investigate the source before taking action |

The rules are intentionally simple and generate leads for human review. An alert is not proof of compromise. In real OT environments, validate changes with operations and account for safety and availability before making changes.

## Suggested exercise

1. Review the topology and inventory.
2. Run the analyzer against the sample events.
3. Inspect each alert and explain the potential operational impact.
4. Propose a control or follow-up action for each finding.
5. Change the sample data or policy in the isolated project and rerun the analyzer to observe how the report changes.
6. Record what you changed and why in a short incident note.

## Framework references

Use these as study references, not as a claim of formal compliance:

- [NIST SP 800-82 Rev. 3: Guide to Operational Technology (OT) Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [ISA/IEC 62443 cybersecurity certificate program](https://www.isa.org/certification/certificate-programs/isa-iec-62443-cybersecurity-certificate-program)
- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)

## Resume wording after completing the lab

> Built a Python-based OT monitoring lab using synthetic warehouse-network telemetry; inventoried simulated assets and generated alerts for unknown devices, unapproved IT-to-OT traffic, and unauthorized Modbus writes.

Add counts or performance results only after measuring them yourself. Clearly label this as a personal or academic lab.

## Safety and scope

This repository is for offline education. Do not run scans or tests against equipment or networks you do not own or have written permission to assess. Do not use this sample as a production OT detection system.
