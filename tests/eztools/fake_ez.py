"""A fake Eric Zimmerman command-line tool for tests (synthetic output only).

Run as a script through a per-test ``<Tool>.cmd`` launcher (``install_fake_ez``). It understands
the EZ flags the steps pass (``-d``/``-f``, ``--csv``, ``--csvf``, ``-q``) and writes the canned
CSVs of ``tests/fixtures/ez/<tool>/`` (``FAKE_EZ_TOOL``, default PECmd) into ``--csv``. With
``--csvf x.csv``, only the canned files named ``x.csv`` / ``x_*.csv`` are written when there are any.

``FAKE_EZ_MODE``:
  ok            every canned CSV, exit 0
  exit2_partial the first canned CSV, coloured error lines on the console, exit 2
  sleep         half of the first canned CSV (flushed), then sleep 600 s (killed on timeout)
  nocsv         no CSV at all, exit 0
  crash         no CSV, an error line on stderr, exit 3
  error0        no CSV, "There was an error: ..." on the console, exit 0
  errproc0      no CSV, "Error processing <file>. Message: ..." on the console, exit 0
  errproc_partial  that error line, then every canned CSV, exit 0
  srum_dirty    SrumECmd's dirty-database error (no CSV, exit 0) unless ``-f`` is in a folder named
                ``sru_copy`` holding ``repaired.marker`` (written by a test's fake esentutl): then ok
  hostile       a CSV with a BOM, embedded newlines and quotes, a 1 MB field, invalid UTF-8 and
                formula-looking values, exit 0
  dirty         the canned CSVs with a truncated last record and ANSI noise on the console, exit 0

``FAKE_EZ_RECORD``: when set, each run appends its argv (JSON) to that file.

Importing this module (tests) only gives the helpers; nothing runs.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "ez"
BIG = 1 << 20
FORMULA = "=cmd|' /C calc'!A0"


def _opt(argv: list[str], flag: str) -> str | None:
    for i, a in enumerate(argv[:-1]):
        if a.lower() == flag.lower():
            return argv[i + 1]
    return None


def _out_name(canned: Path, csvf: str | None) -> str:
    """The name the real tool gives a canned file: ``--csvf x.csv`` renames the main file to
    ``x.csv`` and its companions to ``x_<suffix>.csv`` (PECmd's ``_Timeline``)."""
    if not csvf:
        return canned.name
    stem = Path(csvf).stem
    tool_stem = canned.stem.split("_", 1)
    return f"{stem}_{tool_stem[1]}.csv" if len(tool_stem) == 2 else f"{stem}.csv"


def _hostile_csv() -> bytes:
    header = "Note,SourceFilename,ExecutableName,RunCount,LastRun,FilesLoaded,Directories\r\n"
    rows = [
        ',"C:\\Windows\\Prefetch\\Q.EXE-1.pf","Q ""quoted"" .EXE",1,2026-02-01 00:00:00,'
        '"line one\r\nline two",x\r\n',
        f',C:\\Windows\\Prefetch\\F.EXE-2.pf,{FORMULA},2,2026-02-02 00:00:00,"{"y" * BIG}",z\r\n',
    ]
    return ("\ufeff" + header + "".join(rows)).encode("utf-8") + \
        b",C:\\Windows\\Prefetch\\BAD\xff.EXE-3.pf,BAD\xfe.EXE,3,2026-02-03 00:00:00,,\r\n"


def main(argv: list[str]) -> int:
    rec = os.environ.get("FAKE_EZ_RECORD")
    if rec:
        with open(rec, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    mode = os.environ.get("FAKE_EZ_MODE", "ok")
    tool = os.environ.get("FAKE_EZ_TOOL", "PECmd")
    out = _opt(argv, "--csv")
    src = _opt(argv, "-d") or _opt(argv, "-f")
    if out is None or src is None or not Path(src).exists():
        print(f"fake {tool}: bad arguments {argv}", file=sys.stderr)
        return 1
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    canned = sorted((FIXTURES / tool).glob("*.csv"), key=lambda p: (len(p.name), p.name))
    csvf = _opt(argv, "--csvf")
    if csvf:  # a tool run several ways (MFTECmd: mft.csv, usnjrnl.csv): only the files of this --csvf
        stem = Path(csvf).stem.lower()
        mine = [c for c in canned if c.stem.lower() == stem or c.stem.lower().startswith(stem + "_")]
        canned = mine or canned
    print(f"fake {tool} processing {src}")
    if mode == "nocsv":
        print("No files found")
        return 0
    if mode == "crash":
        print("fatal: synthetic crash", file=sys.stderr)
        return 3
    if mode == "error0":  # what AppCompatCacheParser does on a file that is not a hive
        print(f"There was an error: {src} is not a Registry hive (bad signature)")
        return 0
    if mode == "errproc0":  # JLECmd on a damaged jump list: an error line, no CSV, exit 0
        print(f"Error processing {src}\\x.automaticDestinations-ms. Message: Empty custom destinations jump list")
        return 0
    if mode == "errproc_partial":  # one damaged input among good ones: the error line, the CSVs, exit 0
        print(f"Error processing {src}\\bad.automaticDestinations-ms. Message: Empty custom destinations jump list")
        mode = "ok"
    if mode == "srum_dirty":  # SrumECmd on a dirty SRUDB.dat: an error, no CSV, exit 0
        folder = Path(src).parent
        if not (folder.name == "sru_copy" and (folder / "repaired.marker").is_file()):
            print("Error processing file! Message: JET_errDatabaseDirtyShutdown, Database was not shutdown "
                  "cleanly. The transaction logs were replayed into a copy of the database and, if it was "
                  "still dirty, the copy was repaired with 'esentutl.exe /p'")
            return 0
        mode = "ok"  # a copy the (fake) esentutl repaired: the canned CSVs
    if mode == "hostile":
        (out_dir / _out_name(canned[0], csvf)).write_bytes(_hostile_csv())
        return 0
    if mode == "sleep":
        lines = canned[0].read_bytes().splitlines(keepends=True)
        with open(out_dir / _out_name(canned[0], csvf), "wb") as fh:
            fh.write(b"".join(lines[: 1 + (len(lines) - 1) // 2]))
            fh.flush()
            os.fsync(fh.fileno())
        print("working...", flush=True)
        time.sleep(600)
        return 0
    if mode == "exit2_partial":
        (out_dir / _out_name(canned[0], csvf)).write_bytes(canned[0].read_bytes())
        for i in range(12):
            print(f"\x1b[31mError\x1b[0m line {i}: something broke", flush=True)
        return 2
    for c in canned:
        data = c.read_bytes()
        if mode == "dirty":
            lines = data.splitlines(keepends=True)  # last record cut short (its last field gone)
            data = b"".join(lines[:-1]) + b",".join(lines[-1].rstrip(b"\r\n").split(b",")[:-1]) + b"\r\n"
        (out_dir / _out_name(c, csvf)).write_bytes(data)
    if mode == "dirty":
        print("\x1b[33mWarning\x1b[0m \x1b]0;title\x07odd output\x08", flush=True)
    return 0


# --- test helpers (import only) -----------------------------------------------------------------

def install_fake_ez(root: Path, tool: str = "PECmd", *, version: str = "1.0.0",
                    signature: str = "Valid") -> Path:
    """Write ``<root>/eztools/<tool>/<tool>.cmd`` (launching this script) and a lock entry for it
    (signature Valid, the launcher's real sha256). Returns the launcher path."""
    from toolreg.fakes import sha256, write_lock  # tests/ is on sys.path for every test module

    folder = Path(root) / "eztools" / tool
    folder.mkdir(parents=True, exist_ok=True)
    cmd = folder / f"{tool}.cmd"
    cmd.write_text(f'@echo off\r\n"{sys.executable}" "{Path(__file__).resolve()}" %*\r\n',
                   encoding="utf-8")
    write_lock(root, {tool: {"exe": cmd.name, "signature": signature, "version": version,
                             "exe_sha256": sha256(cmd.read_bytes())}})
    return cmd


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
