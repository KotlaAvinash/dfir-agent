"""DuckDB case store (spec 5.4).

Conventions:
- ``events.ts_utc`` / ``entities.first_seen`` / ``last_seen`` are TIMESTAMPTZ and
  every connection runs with ``TimeZone = 'UTC'``, so naive timestamps are read
  as UTC and results render in UTC.
- The ``user`` column is named plain ``user``: DuckDB resolves a column named
  ``user`` in ``select user from events`` (verified by test), so agents need no
  quoting.  Quoting (``"user"``) also works.
"""
from __future__ import annotations

from pathlib import Path

import duckdb

_SEQUENCES = ("events", "entities", "detections", "artifacts", "hypotheses", "leads", "findings")

_DDL = """
CREATE TABLE IF NOT EXISTS events(
    id BIGINT DEFAULT nextval('events_seq'),
    ts_utc TIMESTAMPTZ, ts_source_tz VARCHAR, evidence_id VARCHAR, host VARCHAR,
    artifact VARCHAR, parser VARCHAR, event_type VARCHAR, user VARCHAR,
    process VARCHAR, pid BIGINT, parent_process VARCHAR, src_ip VARCHAR,
    dst_ip VARCHAR, object_path VARCHAR, action VARCHAR, message VARCHAR,
    extra JSON, raw_ref VARCHAR);
CREATE TABLE IF NOT EXISTS entities(
    id BIGINT DEFAULT nextval('entities_seq'), kind VARCHAR, value VARCHAR,
    first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ, sources VARCHAR);
CREATE TABLE IF NOT EXISTS entity_events(entity_id BIGINT, event_id BIGINT);
CREATE TABLE IF NOT EXISTS detections(
    id BIGINT DEFAULT nextval('detections_seq'), rule_id VARCHAR, rule_name VARCHAR,
    severity VARCHAR, mitre VARCHAR[], event_ids BIGINT[], evidence_id VARCHAR,
    parser VARCHAR);
CREATE TABLE IF NOT EXISTS artifacts(
    id BIGINT DEFAULT nextval('artifacts_seq'), evidence_id VARCHAR, path VARCHAR,
    hashes JSON, extracted_path VARCHAR, recovered BOOLEAN);
CREATE TABLE IF NOT EXISTS hypotheses(
    id BIGINT DEFAULT nextval('hypotheses_seq'), text VARCHAR,
    status VARCHAR DEFAULT 'open', evidence_for VARCHAR, evidence_against VARCHAR,
    round INTEGER);
CREATE TABLE IF NOT EXISTS leads(
    id BIGINT DEFAULT nextval('leads_seq'), description VARCHAR, priority INTEGER,
    assigned_agent VARCHAR, status VARCHAR DEFAULT 'open');
CREATE TABLE IF NOT EXISTS findings(
    id BIGINT DEFAULT nextval('findings_seq'), agent VARCHAR, title VARCHAR,
    severity VARCHAR, confidence VARCHAR, mitre VARCHAR[], narrative VARCHAR,
    event_ids BIGINT[], entity_ids BIGINT[], status VARCHAR DEFAULT 'draft',
    round INTEGER, verify_note VARCHAR);
"""


def open_store(path: Path) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(str(path))
    con.execute("SET TimeZone = 'UTC'")
    for name in _SEQUENCES:
        con.execute(f"CREATE SEQUENCE IF NOT EXISTS {name}_seq START 1")
    con.execute(_DDL)
    return con
