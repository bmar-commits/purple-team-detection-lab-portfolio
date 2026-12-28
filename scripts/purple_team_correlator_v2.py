#!/usr/bin/env python3
"""Purple Team lab correlator (sanitized reproduction of the tested v2 logic).

Reads Wazuh JSON alerts from standard input. Correlates 100206 followed by
100204 for the same agent within 60 seconds. Persists processed event IDs
and incident IDs in SQLite to avoid reporting duplicates after a restart.

This is a portfolio copy reconstructed from the documented lab workflow,
not a byte-for-byte export of the deployed server file.

Limitations: expects PowerShell alert first; relies on the upstream reader
for file replay/rotation; time correlation does not establish causation.
"""

import json
import os
import sqlite3
import sys
from datetime import datetime

DB_PATH = os.environ.get(
    "PT_DB_PATH",
    "/var/lib/purple-team/correlator.db"
)

WINDOW_SECONDS = 60

db = sqlite3.connect(DB_PATH)
db.executescript("""
CREATE TABLE IF NOT EXISTS processed_events (
    event_key TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS powershell_events (
    event_key TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    timestamp REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ps_agent_time
ON powershell_events(agent, timestamp);

CREATE TABLE IF NOT EXISTS incidents (
    task_key TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    powershell_key TEXT NOT NULL,
    time_difference REAL NOT NULL
);
""")

print("Purple Team Correlator v2 started", flush=True)

for line in sys.stdin:
    try:
        alert = json.loads(line)

        rule = str(alert.get("rule", {}).get("id"))
        if rule not in {"100204", "100206"}:
            continue

        agent = str(alert.get("agent", {}).get("id", ""))
        system = alert.get("data", {}).get("win", {}).get("system", {})

        channel = system.get("channel")
        record = system.get("eventRecordID")

        if not agent:
            continue

        if record is not None and channel:
            event_key = f"{agent}:{channel}:{record}"
        else:
            alert_id = alert.get("id")
            if not alert_id:
                continue
            event_key = f"wazuh:{alert_id}"

        timestamp = datetime.strptime(
            alert["timestamp"],
            "%Y-%m-%dT%H:%M:%S.%f%z"
        ).timestamp()

        incident = None

        with db:
            inserted = db.execute(
                "INSERT OR IGNORE INTO processed_events VALUES (?)",
                (event_key,)
            )

            if inserted.rowcount == 0:
                continue

            if rule == "100206":
                db.execute(
                    "INSERT OR IGNORE INTO powershell_events VALUES (?, ?, ?)",
                    (event_key, agent, timestamp)
                )

            elif rule == "100204":
                match = db.execute("""
                    SELECT event_key, timestamp
                    FROM powershell_events
                    WHERE agent = ?
                      AND timestamp BETWEEN ? AND ?
                    ORDER BY timestamp DESC
                    LIMIT 1
                """, (
                    agent,
                    timestamp - WINDOW_SECONDS,
                    timestamp
                )).fetchone()

                if match:
                    ps_key, ps_time = match
                    difference = timestamp - ps_time

                    result = db.execute("""
                        INSERT OR IGNORE INTO incidents
                        VALUES (?, ?, ?, ?)
                    """, (
                        event_key,
                        agent,
                        ps_key,
                        difference
                    ))

                    if result.rowcount == 1:
                        incident = (agent, difference, record)

            # Keep only recent correlation candidates; incident and processed
            # event keys remain stored for duplicate suppression.
            db.execute(
                "DELETE FROM powershell_events WHERE timestamp < ?",
                (timestamp - WINDOW_SECONDS,)
            )

        if incident:
            agent_id, difference, task_record = incident
            print("\n=== CORRELATED INCIDENT ===")
            print("Agent:", agent_id)
            print("Rules: 100206 + 100204")
            print("Time difference:", round(difference, 3), "seconds")
            print("Task event record:", task_record)
            print("Status: Requires investigation")
            print("===========================", flush=True)

    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"Skipped invalid alert: {exc}", file=sys.stderr)
