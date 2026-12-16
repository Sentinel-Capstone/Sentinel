# Sentinel

Passive network threat detection for small and mid-sized organizations that do
not have a full-time security team.

Sentinel monitors a mirrored switch port instead of sitting inline, so it never
adds latency or a failure point to live traffic. It collects network traffic and
SSH authentication logs into an encrypted local database, runs rule-based
detectors alongside an Isolation Forest model, and surfaces each detection on a
web dashboard with the supporting evidence, a severity score, and the matching
MITRE ATT&CK technique.

**Status:** early build. The capture host is configured and hardened, and the
first detection rule is implemented and tested. The dashboard is a UI prototype
running on mock data; storage, the model, and the API are in progress.

## How it works

```
mirrored switch port
        │
        ▼
  capture (tcpdump) ──► parser ──► events ──► SQLCipher database
                                      │
                        ┌─────────────┴─────────────┐
                        ▼                           ▼
                 rule engine (rules/)      Isolation Forest
                        └─────────────┬─────────────┘
                                      ▼
                                    alerts
                                      │
                                      ▼
                          REST API ──► dashboard (React)
```

Everything runs on the appliance. There are no external API calls, no cloud
dependencies, and no telemetry leaves the device.

## Repository layout

| Path | Contents |
| --- | --- |
| `frontend/` | React + TypeScript dashboard (Vite, Tailwind, shadcn/ui) |
| `rules/` | Detection rules; each module exposes a `detect()` function |
| `tests/` | Pytest suite for the detection rules |
| `data/` | Generated MITRE ATT&CK technique reference |
| `scripts/` | Maintenance scripts, including the ATT&CK data build |
| `docs/` | Project documentation, starting with the data format |
| `sample_data/` | Synthetic event and alert fixtures for development |

## Getting started

### Dashboard

```bash
cd frontend
npm ci
npm run dev          # http://localhost:5173
```

Other scripts: `npm run build` (type-check and bundle), `npm run lint`
(oxlint), `npm run format` (prettier).

### Detection rules

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

python rules/portscan.py capture.pcap    # run a rule against a capture
pytest                                   # run the test suite
```

Packet captures and databases are excluded by `.gitignore`. Keep them on the
appliance, or convert them to small JSON samples under `sample_data/` before
committing.

### ATT&CK reference data

`data/attack_techniques.json` is generated from the MITRE ATT&CK STIX bundle,
which is too large to keep in Git. Regenerate it after a bundle update:

```bash
python scripts/build_attack_data.py                      # download the latest bundle
python scripts/build_attack_data.py --source bundle.json # or use a local copy
```

Technique data is derived from [MITRE ATT&CK](https://attack.mitre.org/).

## Detection coverage

The port scan rule (T1046) is verified against three capture scenarios:

| Scenario | 10 s window | 300 s window |
| --- | --- | --- |
| Fast scan, 999 to 1,023 ports | Alert | Alert |
| Slow scan, 6 ports 15 s apart | No alert | Alert |
| Normal traffic | Pending | Pending |

The slow-scan row is the case for pairing rules with the anomaly model: a scan
slower than about one port per minute evades both windows.

## Deployment target

Sentinel runs on a Beelink Mini S13 (Intel N150, 16 GB RAM, 500 GB NVMe) with
two 2.5 GbE ports: one receives mirrored traffic and carries no IP address, the
other carries management traffic only. The host runs Ubuntu Server LTS with
full-disk encryption, key-only SSH, and a host firewall restricted to the
management interface.

## Documentation

- [Data format](docs/data-format.md): event and alert records, plus the SQLite schema

## Team

CYEN capstone project, Louisiana Tech University: Caden Gardner, Nathan
Silvernale, Gabe Amorello, Eli St. Germain, and Asante Riser.
