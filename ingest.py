diff --git a/db.py b/db.py
index 0c8da86..84fdb79 100644
--- a/db.py
+++ b/db.py
@@ -1,7 +1,8 @@
 """
 Postgres access layer for the honeypot pipeline.
 
-Connection string comes from the POSTGRES_CONN_STRING app setting in thAzure Function configuration. Never hardcode it, never commit it.
+Connection string comes from the POSTGRES_CONN_STRING environment variable (loaded from a private .env).
+Never hardcode it, never commit it.
 """
 from __future__ import annotations
 
@@ -39,13 +40,6 @@ CREATE INDEX IF NOT EXISTS idx_honeypot_events_timestamp ON honeypot_events (eve
 CREATE INDEX IF NOT EXISTS idx_honeypot_events_source_ip ON honeypot_events (source_ip);
 CREATE INDEX IF NOT EXISTS idx_honeypot_events_category ON honeypot_events (attack_category);
 CREATE INDEX IF NOT EXISTS idx_honeypot_events_resp_status ON honeypot_events (resp_status);
-
-CREATE TABLE IF NOT EXISTS processed_blobs (
-    blob_name TEXT PRIMARY KEY,
-    processed_at TIMESTAMPTZ DEFAULT now(),
-    event_count INTEGER,
-    quarantine_count INTEGER
-);
 """
 
 INSERT_SQL = """
@@ -79,29 +73,38 @@ def ensure_schema(conn) -> None:
         cur.execute(SCHEMA_SQL)
 
 
-def is_blob_processed(conn, blob_name: str) -> bool:
-    with conn.cursor() as cur:
-        cur.execute("SELECT 1 FROM processed_blobs WHERE blob_name = %s", (blob_name,))
-        return cur.fetchone() is not None
+# Errors caused by ONE bad row (permanent: retrying will never fix them).
+# Deliberately excludes OperationalError / InterfaceError: a database outage is
+# transient and must propagate so the offset does not advance and the batch is
+# retried on the next run.
+ROW_ERRORS = (psycopg2.DataError, psycopg2.IntegrityError, ValueError, RecursionError)
 
 
-def mark_blob_processed(conn, blob_name: str, event_count: int, quarantine_count: int) -> None:
-    with conn.cursor() as cur:
-        cur.execute(
-            "INSERT INTO processed_blobs (blob_name, event_count, quarantine_count) "
-            "VALUES (%s, %s, %s) ON CONFLICT (blob_name) DO NOTHING",
-            (blob_name, event_count, quarantine_count),
-        )
-
+def insert_events(conn, events: Iterable[HoneypotEvent]):
+    """
+    Insert events one at a time, each inside a SAVEPOINT, so a single row the
+    database rejects is rolled back alone instead of poisoning the batch.
 
-def insert_events(conn, events: Iterable[HoneypotEvent]) -> int:
-    rows = [e.to_db_row() for e in events]
-    if not rows:
-        return 0
+    Returns (inserted, rejected). `inserted` is the number of rows actually
+    written (ON CONFLICT DO NOTHING skips are not counted). `rejected` is a
+    list of (event, reason) for rows to quarantine.
+    """
+    inserted = 0
+    rejected: list[tuple[HoneypotEvent, str]] = []
     with conn.cursor() as cur:
-        for row in rows:
-            row["headers"] = Json(row["headers"])
-            row["payload"] = Json(row["payload"])
-            row["raw"] = Json(row["raw"])
-            cur.execute(INSERT_SQL, row)
-    return len(rows)
+        for ev in events:
+            try:
+                row = ev.to_db_row()
+                for key in ("headers", "payload", "raw"):
+                    row[key] = Json(row[key])
+                cur.execute("SAVEPOINT ev")
+                try:
+                    cur.execute(INSERT_SQL, row)
+                    inserted += cur.rowcount
+                    cur.execute("RELEASE SAVEPOINT ev")
+                except ROW_ERRORS:
+                    cur.execute("ROLLBACK TO SAVEPOINT ev")
+                    raise
+            except ROW_ERRORS as exc:
+                rejected.append((ev, f"{type(exc).__name__}: {exc}"))
+    return inserted, rejected
diff --git a/log_schema.py b/log_schema.py
index 52c1fb0..abd6b94 100644
--- a/log_schema.py
+++ b/log_schema.py
@@ -17,6 +17,7 @@ from __future__ import annotations
 
 import hashlib
 import json
+import re
 from dataclasses import dataclass, field
 from datetime import datetime, timezone
 from typing import Any
@@ -143,6 +144,82 @@ def categorize_route(route: str, query: str = "") -> str:
     return "unknown"
 
 
+# --- input hardening ------------------------------------------------------
+# Everything in a request log line is attacker-controlled. Postgres rejects
+# NUL characters (TEXT and JSONB), lone surrogates, NaN/Infinity in JSONB and
+# out-of-range integers, and Python recurses on deep nesting. Each of those
+# used to abort the whole ingest batch. They are neutralised here, at the
+# schema boundary, so nothing downstream sees them.
+MAX_JSON_DEPTH = 32   # a decoy log line has no legitimate reason to nest deeper
+_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
+
+
+def _clean_str(s: str) -> str:
+    if "\x00" in s:
+        # Postgres cannot store NUL. Keep the evidence (null-byte injection is a
+        # real probe class) as a visible 4-char escape instead of dropping it.
+        s = s.replace("\x00", "\\x00")
+    return _LONE_SURROGATE.sub("\ufffd", s)
+
+
+def sanitize(value: Any, max_depth: int = MAX_JSON_DEPTH) -> Any:
+    """
+    Return a copy of a parsed-JSON value with NULs escaped as \\x00 and lone
+    surrogates replaced, in keys and values at any depth. Iterative on
+    purpose: a recursive walk would hit the same recursion limit it defends
+    against. Raises NormalizationError if nesting exceeds max_depth.
+    """
+    out: list[Any] = [None]
+    stack: list[tuple[Any, Any, Any, int]] = [(value, out, 0, 0)]
+    while stack:
+        src, dst, key, depth = stack.pop()
+        if isinstance(src, str):
+            dst[key] = _clean_str(src)
+        elif isinstance(src, (dict, list)):
+            if depth >= max_depth:
+                raise NormalizationError(f"nesting deeper than {max_depth}")
+            if isinstance(src, dict):
+                new_d: dict[str, Any] = {}
+                dst[key] = new_d
+                for k, v in src.items():
+                    ck = _clean_str(k) if isinstance(k, str) else str(k)
+                    new_d[ck] = None
+                    stack.append((v, new_d, ck, depth + 1))
+            else:
+                new_l: list[Any] = [None] * len(src)
+                dst[key] = new_l
+                for i, v in enumerate(src):
+                    stack.append((v, new_l, i, depth + 1))
+        else:
+            dst[key] = src
+    return out[0]
+
+
+def _opt_str(v: Any) -> str | None:
+    """Coerce to a string for TEXT columns; psycopg2 cannot adapt dict/list."""
+    if v is None:
+        return None
+    if isinstance(v, str):
+        return v
+    try:
+        return json.dumps(v)
+    except (TypeError, ValueError):
+        return str(v)
+
+
+def _opt_int32(v: Any) -> int | None:
+    """Coerce to a Postgres INTEGER or None. The original value stays in `raw`."""
+    if isinstance(v, bool):
+        return None
+    try:
+        n = int(v) if isinstance(v, (int, str)) else None
+    except ValueError:
+        return None
+    if n is None or not (-(2**31) <= n < 2**31):
+        return None
+    return n
+
+
 @dataclass
 class HoneypotEvent:
     event_timestamp: datetime
@@ -196,6 +273,7 @@ def normalize_event(raw: dict[str, Any]) -> HoneypotEvent:
     callers should catch this and quarantine the line, not skip it silently.
     """
     try:
+        raw = sanitize(raw)
         ts_raw = raw.get("timestamp") or raw.get("time") or raw.get("ts")
         if ts_raw is None:
             raise NormalizationError("missing timestamp field")
@@ -219,11 +297,11 @@ def normalize_event(raw: dict[str, Any]) -> HoneypotEvent:
             source_ip=str(source_ip),
             route_hit=str(route_hit),
             http_method=str(http_method).upper(),
-            attack_category=categorize_route(str(route_hit), raw.get("query") or ""),
-            resp_status=raw.get("resp_status"),
-            src_port=raw.get("src_port"),
-            query=raw.get("query") or None,
-            user_agent=raw.get("user_agent"),
+            attack_category=categorize_route(str(route_hit), _opt_str(raw.get("query")) or ""),
+            resp_status=_opt_int32(raw.get("resp_status")),
+            src_port=_opt_str(raw.get("src_port")),
+            query=_opt_str(raw.get("query") or None),
+            user_agent=_opt_str(raw.get("user_agent")),
             headers=raw.get("headers") or {},
             payload=raw.get("payload") if raw.get("payload") is not None else raw.get("body", ""),
             raw=raw,
diff --git a/tests/test_poison_pills.py b/tests/test_poison_pills.py
new file mode 100644
index 0000000..c73a79a
--- /dev/null
+++ b/tests/test_poison_pills.py
@@ -0,0 +1,157 @@
+"""
+Regression tests: no single log line may stall ingestion.
+
+Needs a throwaway Postgres (UTF8). Set POSTGRES_TEST_CONN, e.g.
+    POSTGRES_TEST_CONN=postgresql://user:pw@localhost:5432/honeytest pytest -q
+The tests DROP honeypot_events, so never point this at real data.
+"""
+import json
+import os
+import sys
+from pathlib import Path
+
+import pytest
+
+sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
+
+CONN = os.environ.get("POSTGRES_TEST_CONN")
+pytestmark = pytest.mark.skipif(not CONN, reason="POSTGRES_TEST_CONN not set")
+
+import psycopg2  # noqa: E402
+
+
+@pytest.fixture
+def env(tmp_path, monkeypatch):
+    monkeypatch.setenv("POSTGRES_CONN_STRING", CONN)
+    monkeypatch.setenv("HONEYPOT_VM_IP", "unused")
+    import ingest
+    monkeypatch.setattr(ingest, "pull_log", lambda: None)
+    monkeypatch.setattr(ingest, "LOCAL_LOG_COPY", str(tmp_path / "decoy.log"))
+    monkeypatch.setattr(ingest, "STATE_FILE", str(tmp_path / ".offset"))
+    monkeypatch.setattr(ingest, "QUARANTINE_FILE", str(tmp_path / "q.jsonl"))
+    c = psycopg2.connect(CONN); c.autocommit = True
+    c.cursor().execute("DROP TABLE IF EXISTS honeypot_events")
+    c.close()
+    return ingest
+
+
+def rows():
+    c = psycopg2.connect(CONN)
+    cur = c.cursor()
+    try:
+        cur.execute("SELECT route_hit FROM honeypot_events ORDER BY route_hit")
+        return [r[0] for r in cur.fetchall()]
+    except psycopg2.errors.UndefinedTable:
+        return []
+    finally:
+        c.close()
+
+
+def good(i, **over):
+    d = {"timestamp": f"2026-12-01T00:00:{i:02d}+00:00", "src_ip": f"203.0.113.{i}",
+         "path": f"/probe{i}", "method": "GET", "resp_status": 404,
+         "user_agent": "curl/8", "headers": {}, "body": ""}
+    d.update(over)
+    return d
+
+
+def _raw(path_or_extra):  # a raw JSON text line, for inputs json.dumps can't make
+    return path_or_extra
+
+
+HOSTILE = {
+    "nul_in_path":      json.dumps(good(10, path="/a\x00b")),
+    "nul_in_header":    json.dumps(good(10, headers={"X": "a\x00b"})),
+    "nul_in_key":       json.dumps(good(10, headers={"k\x00": "v"})),
+    "resp_status_text": json.dumps(good(10, resp_status="abc")),
+    "resp_status_huge": json.dumps(good(10, resp_status=10**12)),
+    "user_agent_dict":  json.dumps(good(10, user_agent={"a": 1})),
+    "lone_surrogate":   '{"timestamp":"2026-12-01T00:00:10+00:00","src_ip":"1.1.1.1","path":"/a\\ud800b"}',
+    "nan_payload":      '{"timestamp":"2026-12-01T00:00:10+00:00","src_ip":"1.1.1.1","path":"/x","payload":NaN}',
+    "deep_100000":      '{"timestamp":"2026-12-01T00:00:10+00:00","src_ip":"1.1.1.1","path":"/x","payload":' + "[" * 100000 + "]" * 100000 + "}",
+    "deep_900":         '{"timestamp":"2026-12-01T00:00:10+00:00","src_ip":"1.1.1.1","path":"/x","payload":' + "[" * 900 + "]" * 900 + "}",
+    "oversize_line":    json.dumps(good(10, body="A" * 1_500_000)),
+    "not_an_object":    "[1,2,3]",
+    "bare_string":      '"just a string"',
+    "garbage":          "\x00\x01\x02 not json at all",
+}
+
+
+@pytest.mark.parametrize("name", sorted(HOSTILE))
+def test_hostile_line_never_stalls(env, name):
+    log = Path(env.LOCAL_LOG_COPY)
+    log.write_text("\n".join([json.dumps(good(1)), HOSTILE[name], json.dumps(good(2))]) + "\n")
+    env.main()                                    # must not raise
+    with log.open("a") as f:                      # next timer tick: more good traffic
+        f.write(json.dumps(good(3)) + "\n")
+    env.main()                                    # must not raise, must keep going
+    got = rows()
+    assert {"/probe1", "/probe2", "/probe3"} <= set(got)
+    assert int(Path(env.STATE_FILE).read_text()) == log.stat().st_size
+
+
+def test_partial_trailing_line_is_not_lost(env):
+    log = Path(env.LOCAL_LOG_COPY)
+    full = json.dumps(good(2)) + "\n"
+    half = json.dumps(good(3))
+    log.write_text(json.dumps(good(1)) + "\n" + full + half[:30])   # writer mid-line
+    env.main()
+    assert rows() == ["/probe1", "/probe2"]
+    assert not Path(env.QUARANTINE_FILE).exists()                   # not mistaken for bad JSON
+    with log.open("a") as f:
+        f.write(half[30:] + "\n")                                    # writer finishes the line
+    env.main()
+    assert rows() == ["/probe1", "/probe2", "/probe3"]               # exactly once
+
+
+def test_database_outage_is_retried_not_quarantined(env, monkeypatch):
+    log = Path(env.LOCAL_LOG_COPY)
+    log.write_text(json.dumps(good(1)) + "\n" + json.dumps(good(2)) + "\n")
+    monkeypatch.setenv("POSTGRES_CONN_STRING", "postgresql://postgres@127.0.0.1:1/none")
+    with pytest.raises(psycopg2.OperationalError):
+        env.main()
+    assert not Path(env.STATE_FILE).exists()                         # offset NOT advanced
+    assert not Path(env.QUARANTINE_FILE).exists()                    # good rows NOT blamed
+    monkeypatch.setenv("POSTGRES_CONN_STRING", CONN)                 # database comes back
+    env.main()
+    assert rows() == ["/probe1", "/probe2"]
+
+
+def test_inserted_count_ignores_duplicates(env, capsys):
+    log = Path(env.LOCAL_LOG_COPY)
+    log.write_text(json.dumps(good(1)) + "\n" + json.dumps(good(2)) + "\n")
+    env.main()
+    Path(env.STATE_FILE).unlink()                                    # force a full re-read
+    env.main()
+    out = capsys.readouterr().out
+    assert "Inserted 2 new event(s), 0 duplicate(s)" in out
+    assert "Inserted 0 new event(s), 2 duplicate(s)" in out
+
+
+def test_unicode_line_separator_does_not_split_an_event(env):
+    log = Path(env.LOCAL_LOG_COPY)
+    log.write_text('{"timestamp":"2026-12-01T00:00:01+00:00","src_ip":"1.1.1.1","path":"/a\u2028b"}\n',
+                   encoding="utf-8")
+    env.main()
+    assert rows() == ["/a\u2028b"]
+
+
+def test_sanitize_unit():
+    from log_schema import sanitize, NormalizationError, MAX_JSON_DEPTH
+    clean = sanitize({"a\x00": ["x\x00y", {"k": "\ud800"}], "n": 1, "f": 1.5, "none": None})
+    assert clean == {"a\\x00": ["x\\x00y", {"k": "\ufffd"}], "n": 1, "f": 1.5, "none": None}
+    deep_ok = cur = []
+    for _ in range(MAX_JSON_DEPTH - 1):
+        nxt = []; cur.append(nxt); cur = nxt
+    sanitize(deep_ok)                                                # at the limit: fine
+    too_deep = cur = []
+    for _ in range(MAX_JSON_DEPTH + 5):
+        nxt = []; cur.append(nxt); cur = nxt
+    with pytest.raises(NormalizationError):
+        sanitize(too_deep)
+
+
+def test_nul_probe_is_preserved_as_visible_escape(env):
+    Path(env.LOCAL_LOG_COPY).write_text(json.dumps(good(1, path="/index.php\x00.jpg")) + "\n")
+    env.main()
+    assert rows() == ["/index.php\\x00.jpg"]          # evidence kept, not silently dropped
