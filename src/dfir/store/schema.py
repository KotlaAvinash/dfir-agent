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
    extra JSON, raw_ref VARCHAR, category VARCHAR, family VARCHAR, source_file VARCHAR);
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
    for col in ("category", "family", "source_file"):  # case DBs created before these existed
        con.execute(f"ALTER TABLE events ADD COLUMN IF NOT EXISTS {col} VARCHAR")
    return con


def open_agent_store(path: Path, memory_limit: str = "4GB",
                     threads: int = 4) -> duckdb.DuckDBPyConnection:
    """Open an existing case DB for the LLM agents with engine-level lockdown.

    ``enable_external_access = false`` makes DuckDB itself refuse every
    filesystem/network access (read_csv, read_text, COPY, ATTACH, httpfs,
    ``query('...')`` tricks, extension install/load) and ``lock_configuration``
    prevents the settings being switched back.  No schema is created or altered
    (use ``open_store`` first); reads and ordinary INSERTs still work.

    The TimeZone must be set *before* locking: with external access off the ICU
    extension can no longer be autoloaded, and a locked config rejects SET.
    (Passing TimeZone via ``config=`` fails for the same autoload reason, so the
    lock is applied with SET statements after the TimeZone is initialised.)

    ``memory_limit`` and ``threads`` bound what an agent query can consume; they
    are set after external access is disabled and before the lock, so the agent
    cannot raise them.

    The pipeline/loader connection must be closed first.  The settings are
    applied with SET, so they are database-instance-wide (verified on DuckDB
    2.0.1): another connection opened with the default config in the same
    process shares the same locked instance (no error is raised), and a
    still-open loader connection would suddenly lose file access (e.g. the bulk
    ``read_json`` path).  Opening with ``config={"enable_external_access": False}``
    instead raises ``ConnectionException: Can't open a connection to same
    database file with a different configuration than existing connections``
    while another connection is open, hence the SET approach.
    """
    con = duckdb.connect(str(path))
    con.execute("SET TimeZone = 'UTC'")
    con.execute("SELECT now()::VARCHAR")  # force ICU to load before external access is disabled
    con.execute("SET enable_external_access = false")
    con.execute("SET memory_limit = ?", [str(memory_limit)])
    con.execute("SET threads = ?", [int(threads)])
    con.execute("SET lock_configuration = true")
    return con
