"""
Pull-based ingester. Runs on the home server on a timer (systemd or cron): pulls
the decoy's log over SSH with rsync, normalizes each line, and writes events
into Postgres.

Configuration comes from the environment. Keep real values in a private .env
(chmod 600), never in git:
    HONEYPOT_VM_IP, HONEYPOT_SSH_USER, HONEYPOT_SSH_KEY, HONEYPOT_REMOTE_LOG,
    POSTGRES_CONN_STRING

Requires key-based SSH from this box to the decoy (no password prompt) and
rsync installed locally.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from log_schema import normalize_event, NormalizationError
from db import get_connection, ensure_schema, insert_events

# --- configuration -----------------------------------------------------
SSH_KEY = os.path.expanduser(os.environ.get("HONEYPOT_SSH_KEY", ""))
REMOTE_USER = os.environ.get("HONEYPOT_SSH_USER", "")
REMOTE_HOST = os.environ.get("HONEYPOT_VM_IP", "")
REMOTE_LOG_PATH = os.environ.get("HONEYPOT_REMOTE_LOG", "")

LOCAL_DIR = os.path.dirname(os.path.abspath(__file__))
LOCAL_LOG_COPY = os.path.join(LOCAL_DIR, "decoy.log")
STATE_FILE = os.path.join(LOCAL_DIR, ".ingest_offset")
QUARANTINE_FILE = os.path.join(LOCAL_DIR, "quarantine.jsonl")

# --- input limits ------------------------------------------------------
MAX_READ_BYTES = 32 * 1024 * 1024        # per run; the rest is picked up next run
MAX_LINE_BYTES = 1024 * 1024             # longer lines are quarantined, not parsed
QUARANTINE_PREVIEW = 2000                # chars of the offending line we keep
MAX_QUARANTINE_BYTES = 50 * 1024 * 1024  # stop appending past this; log instead


def pull_log() -> None:
    required = {
        "HONEYPOT_SSH_KEY": SSH_KEY,
        "HONEYPOT_SSH_USER": REMOTE_USER,
        "HONEYPOT_VM_IP": REMOTE_HOST,
        "HONEYPOT_REMOTE_LOG": REMOTE_LOG_PATH,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        print(f"Missing env vars: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "rsync", "-az",
        "-e", f"ssh -i {SSH_KEY} -o StrictHostKeyChecking=accept-new",
        f"{REMOTE_USER}@{REMOTE_HOST}:{REMOTE_LOG_PATH}",
        LOCAL_LOG_COPY,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"rsync failed: {result.stderr}", file=sys.stderr)
        sys.exit(1)


def get_offset() -> int:
    if not os.path.exists(STATE_FILE):
        return 0
    with open(STATE_FILE) as f:
        return int(f.read().strip() or 0)


def set_offset(offset: int) -> None:
    with open(STATE_FILE, "w") as f:
        f.write(str(offset))


def _strict_constant(name: str):
    # json.loads accepts NaN/Infinity by default; Postgres JSONB rejects them.
    raise ValueError(f"non-standard JSON constant: {name}")


def _q(stage: str, error: str, text: str) -> dict:
    return {"stage": stage, "error": error[:300], "line": text[:QUARANTINE_PREVIEW]}


def process_new_lines(offset: int) -> tuple[list, list, int]:
    events = []
    quarantine = []

    with open(LOCAL_LOG_COPY, "rb") as f:
        f.seek(offset)
        chunk = f.read(MAX_READ_BYTES)

    # Only consume COMPLETE lines. A half-written trailing line stays unread
    # until its newline arrives, instead of being quarantined and lost.
    last_nl = chunk.rfind(b"\n")
    if last_nl == -1:
        if len(chunk) > MAX_LINE_BYTES:
            quarantine.append(_q("read", "oversize data with no line terminator",
                                 chunk[:QUARANTINE_PREVIEW].decode("utf-8", "replace")))
            return events, quarantine, offset + len(chunk)
        return events, quarantine, offset
    complete = chunk[: last_nl + 1]
    new_offset = offset + len(complete)

    # Split on b"\n" only. str.splitlines() also splits on U+2028, \x0b, \x0c,
    # \x1c-\x1e, which cuts a single valid JSON line in half.
    for raw_line in complete.split(b"\n"):
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_LINE_BYTES:
            quarantine.append(_q("read", f"line of {len(raw_line)} bytes exceeds limit",
                                 raw_line[:QUARANTINE_PREVIEW].decode("utf-8", "replace")))
            continue
        text = raw_line.decode("utf-8", errors="replace").strip()
        try:
            raw_dict = json.loads(text, parse_constant=_strict_constant)
            events.append(normalize_event(raw_dict))
        except NormalizationError as exc:
            quarantine.append(_q("normalize", str(exc), text))
        except Exception as exc:  # JSONDecodeError, RecursionError, ValueError, ...
            # One hostile line must never be able to stop the pipeline.
            quarantine.append(_q("parse", f"{type(exc).__name__}: {exc}", text))

    return events, quarantine, new_offset


def write_quarantine(items: list) -> None:
    if not items:
        return
    if os.path.exists(QUARANTINE_FILE) and os.path.getsize(QUARANTINE_FILE) > MAX_QUARANTINE_BYTES:
        print(f"Quarantine file over cap; dropped {len(items)} item(s).", file=sys.stderr)
        return
    with open(QUARANTINE_FILE, "a") as f:
        for item in items:
            f.write(json.dumps(item) + "\n")
    print(f"Quarantined {len(items)} line(s) — see {QUARANTINE_FILE}")


def main() -> None:
    pull_log()

    offset = get_offset()
    file_size = os.path.getsize(LOCAL_LOG_COPY)

    if file_size < offset:
        # Log got rotated/truncated on the remote side — start over from 0
        # rather than crash or silently miss everything.
        print("Log file shrank — assuming rotation, resetting offset to 0.")
        offset = 0

    events, quarantine, new_offset = process_new_lines(offset)

    if events:
        # Transient failures (database down) raise here on purpose: the offset
        # is NOT advanced and the next run retries. Per-row failures do not
        # raise; insert_events() returns them as `rejected`.
        with get_connection() as conn:
            ensure_schema(conn)
            inserted, rejected = insert_events(conn, events)
        dupes = len(events) - inserted - len(rejected)
        print(f"Inserted {inserted} new event(s), {dupes} duplicate(s), {len(rejected)} rejected.")
        for ev, reason in rejected:
            quarantine.append(_q("insert", reason, json.dumps(ev.raw, default=str)))
    else:
        print("No new events.")

    write_quarantine(quarantine)
    set_offset(new_offset)


if __name__ == "__main__":
    main()
