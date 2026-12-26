"""Persistent scan snapshots and conflict events."""
import sqlite3
from contextlib import contextmanager
import json
from datetime import datetime, timezone
from pathlib import Path
from network import conflicts

DB = Path(__file__).with_name("network.db")


@contextmanager
def connect():
    connection = sqlite3.connect(DB)
    connection.row_factory = sqlite3.Row
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY, mode TEXT, segment TEXT, scanned_at TEXT,
            duration REAL, observations TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, mode TEXT, segment TEXT, ip TEXT,
            macs TEXT, detected_at TEXT, last_seen TEXT, status TEXT,
            verified_at TEXT, verification TEXT
        );
    """)
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def save_scan(mode, segment, groups, duration):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect() as db:
        db.execute("INSERT INTO scans(mode, segment, scanned_at, duration, observations) VALUES (?, ?, ?, ?, ?)", (mode, segment, now, duration, json.dumps(groups)))
        for ip, macs in conflicts(groups).items():
            event = db.execute("SELECT id FROM events WHERE mode=? AND segment=? AND ip=? AND status='Open' ORDER BY id DESC LIMIT 1", (mode, segment, ip)).fetchone()
            if event:
                db.execute("UPDATE events SET macs=?, last_seen=? WHERE id=?", (json.dumps(macs), now, event["id"]))
            else:
                db.execute("INSERT INTO events(mode, segment, ip, macs, detected_at, last_seen, status) VALUES (?, ?, ?, ?, ?, ?, 'Open')", (mode, segment, ip, json.dumps(macs), now, now))


def event_history(mode=None, segment=None):
    with connect() as db:
        if mode is None:
            rows = db.execute("SELECT * FROM events ORDER BY id DESC").fetchall()
        else:
            rows = db.execute("SELECT * FROM events WHERE mode=? AND segment=? ORDER BY id DESC", (mode, segment)).fetchall()
        return [dict(row) for row in rows]


def verify_event(event_id, note):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect() as db:
        db.execute("UPDATE events SET status='Verified', verified_at=?, verification=? WHERE id=? AND status='Open'", (now, note, event_id))


def recent_scans():
    with connect() as db:
        return [dict(row) for row in db.execute("SELECT id, mode, segment, scanned_at, duration, observations FROM scans ORDER BY id DESC LIMIT 100")]
