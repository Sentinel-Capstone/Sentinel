# Data Format

Sentinel moves two record types through the pipeline: **events** (what was
observed) and **alerts** (what a detector concluded about those events). Both are
JSON objects with a fixed field set, written as JSON Lines (one object per line)
and stored as columns in SQLite.

Every component reads and writes these names. Do not rename a field without
updating this document and the components that depend on it.

Sample records live in [`sample_data/`](../sample_data/).

## Event

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Unique event identifier, e.g. `evt-000123` |
| `timestamp` | string | ISO 8601, UTC |
| `source` | string | `auth` or `network` |
| `event_type` | string | e.g. `ssh_login_failed`, `tcp_syn` |
| `src_ip` | string | Source address |
| `dst_ip` | string | Destination address |
| `user` | string | Account name; `null` for network events |
| `port` | integer | Destination port |
| `details` | string | Short human-readable summary |
| `raw` | string | Original log line or packet summary |

```json
{"id": "evt-000123", "timestamp": "2027-01-15T14:32:07Z", "source": "auth", "event_type": "ssh_login_failed", "src_ip": "192.168.1.45", "dst_ip": "192.168.1.10", "user": "admin", "port": 22, "details": "Failed password", "raw": "<original log line>"}
```

## Alert

| Field | Type | Description |
| --- | --- | --- |
| `alert_id` | string | Unique alert identifier, e.g. `alr-000045` |
| `event_id` | string | Event that triggered the alert (see note below) |
| `timestamp` | string | ISO 8601, UTC |
| `detector` | string | `rule` or `model` |
| `rule_name` | string | Rule or model name, e.g. `port_scan` |
| `score` | number | Confidence or anomaly score, `0.0` to `1.0` |
| `severity` | string | `low`, `medium`, `high`, or `critical` |
| `attack_technique` | string | MITRE ATT&CK technique, e.g. `T1046` |
| `evidence` | string | What the detector saw, in analyst-readable form |

```json
{"alert_id": "alr-000045", "event_id": "evt-000123", "timestamp": "2027-01-15T14:32:09Z", "detector": "rule", "rule_name": "ssh_brute_force", "score": 0.87, "severity": "high", "attack_technique": "T1110", "evidence": "12 failed logins from 192.168.1.45 in 60 seconds"}
```

## Enumerations

| Field | Allowed values |
| --- | --- |
| `source` | `auth`, `network` |
| `detector` | `rule`, `model` |
| `severity` | `low`, `medium`, `high`, `critical` |

The dashboard filters depend on these values, so they are closed lists.

## SQLite schema

Proposed schema for the storage layer. It uses the field names above so records
move between JSON and the database without translation.

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS events (
    id          TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,          -- ISO 8601, UTC
    source      TEXT NOT NULL CHECK (source IN ('auth', 'network')),
    event_type  TEXT NOT NULL,
    src_ip      TEXT,
    dst_ip      TEXT,
    user        TEXT,
    port        INTEGER,                -- destination port
    details     TEXT,
    raw         TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id          TEXT PRIMARY KEY,
    event_id          TEXT,
    timestamp         TEXT NOT NULL,
    detector          TEXT NOT NULL CHECK (detector IN ('rule', 'model')),
    rule_name         TEXT,
    score             REAL,
    severity          TEXT NOT NULL
                      CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    attack_technique  TEXT,
    evidence          TEXT,
    FOREIGN KEY (event_id) REFERENCES events (id)
);

CREATE INDEX IF NOT EXISTS idx_events_time ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src  ON events (src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts (timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_sev  ON alerts (severity);
```

## Open items

These are unresolved and need a decision before the detection work merges:

1. **Packet fields.** A port scan rule needs to distinguish SYN-only packets
   from normal traffic, and the event format has no `protocol` or `tcp_flags`
   field. Adding both as optional columns is the smallest fix.
2. **Port meaning.** `port` is the destination port. If any rule needs the
   source port, add `src_port` rather than overloading `port`.
3. **Alert to event cardinality.** A scan involves hundreds of events, but
   `event_id` holds one. The working assumption is to store the triggering
   event and put counts in `evidence`, e.g. `1023 ports in 10s`.
4. **Dashboard field names.** The current dashboard mock data uses camelCase
   (`primary_key`, `sourceIp`, `priority`). It needs a mapping layer, or a
   rename to match this format.
