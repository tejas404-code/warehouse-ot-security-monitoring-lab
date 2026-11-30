# Simulated Network Design

This lab uses fictional RFC 5737-style private addresses and synthetic events. It does not create virtual machines or transmit packets.

```mermaid
flowchart LR
  A["Analyst workstation
IT zone"] -->|"unapproved flow alert"| B["OT boundary"]
  B --> C["Engineering workstation
OT zone"]
  C -->|"approved Modbus writes"| D["Simulated PLCs"]
  E["HMI and historian
OT zone"] --> D
```

## Zones and example assets

- **IT zone:** analyst workstation used to review reports.
- **OT zone:** engineering workstation, simulated PLCs, HMI, and historian.
- **Trust boundary:** policy file represents the expected restrictions between IT and OT.

The sample analyzer flags all IT-to-OT flows unless an exact source, destination, protocol, and destination port tuple appears in `config/policy.json`. This is a teaching example, not a recommended production policy. Real environments need architecture-specific design and operational review.
