"""Test-only Volatility backend with ``run_plugin``'s signature (``Settings.volatility_backend =
"fake_vol:run_plugin"``; tests/parsers must be on ``sys.path``, also for spawned step workers).

Canned rows per plugin name use the real Volatility 3 (2.28) column names and synthetic values.
Behaviour is chosen by the image file name:

- ``nosymbols.mem``: every plugin raises ``VolError("symbols")`` before any row
- ``nokernel.mem``: every plugin raises ``VolError("no_kernel")`` before any row
- ``halfbad.mem``: the second plugin of the ``processes`` and ``registry`` groups
  (``HALFBAD_PLUGINS``) yields its first row, then raises ``VolError("plugin")``
- ``nohost.mem``: ``windows.envars.Envars`` has no ``COMPUTERNAME`` variable
- anything else: the canned rows; the envars give ``COMPUTERNAME`` = ``WS-TEST01``

A plugin without canned rows raises ``VolError("unknown_plugin")``. When ``log_path`` is given,
one line per call is appended to it (as the real backend has Volatility log there).
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from dfir.parsers.vol_backend import VolError

HOSTNAME = "WS-TEST01"
HALFBAD_PLUGINS = frozenset({"windows.pstree.PsTree", "windows.registry.userassist.UserAssist"})
CALLS: list[tuple[str, str]] = []  # (image file name, plugin) per call, for tests in this process
CLOSED_EARLY: list[tuple[str, str]] = []  # (image file name, plugin) closed before their last row


def _t(minute: int) -> datetime:
    return datetime(2026, 1, 2, 3, minute, 5, tzinfo=timezone.utc)


def _proc(pid, ppid, name, off, minute, **more):
    row = {"PID": pid, "PPID": ppid, "ImageFileName": name, "Offset(V)": off, "Threads": 4,
           "Handles": 100, "SessionId": 0 if pid < 1000 else 1, "Wow64": False,
           "CreateTime": _t(minute), "ExitTime": None}
    row.update(more)
    if "Path" not in more:
        row["File output"] = "Disabled"
    return row


_PROCS = [
    (4, 0, "System", 0xFFFF800000001000, 0, r"", ""),
    (424, 4, "smss.exe", 0xFFFF800000002000, 1, r"\SystemRoot\System32\smss.exe",
     r"C:\Windows\System32\smss.exe"),
    (600, 424, "services.exe", 0xFFFF800000003000, 2, r"C:\Windows\system32\services.exe",
     r"C:\Windows\system32\services.exe"),
    (4321, 600, "evil.exe", 0xFFFF800000004000, 30, r"C:\ProgramData\upd\evil.exe",
     r"C:\ProgramData\upd\evil.exe -k beacon.example"),
]

ROWS: dict[str, list[tuple[int, dict]]] = {
    "windows.info.Info": [(0, {"Variable": k, "Value": v}) for k, v in [
        ("Kernel Base", "0xf80000000000"),
        ("DTB", "0x1aa000"),
        ("Symbols", "file:///symbols/windows/ntkrnlmp.pdb/00000000000000000000000000000000-1.json.xz"),
        ("Is64Bit", "True"),
        ("IsPAE", "False"),
        ("layer_name", "0 WindowsIntel32e"),
        ("memory_layer", "1 FileLayer"),
        ("KdVersionBlock", "0xf80000c00000"),
        ("Major/Minor", "15.19041"),
        ("MachineType", "34404"),
        ("KeNumberProcessors", "4"),
        ("SystemTime", "2026-01-02 04:00:00.000000+00:00"),
        ("NtSystemRoot", r"C:\Windows"),
        ("NtProductType", "NtProductWinNt"),
        ("NtMajorVersion", "10"),
        ("NtMinorVersion", "0"),
        ("PE MajorOperatingSystemVersion", "10"),
        ("PE MinorOperatingSystemVersion", "0"),
        ("PE Machine", "34404"),
        ("PE TimeDateStamp", "Thu Jan  1 00:00:00 2026"),
    ]],
    "windows.envars.Envars": [
        (0, {"PID": 424, "Process": "smss.exe", "Block": "0x1f0000", "Variable": "Path",
             "Value": r"C:\Windows\System32"}),
        (0, {"PID": 424, "Process": "smss.exe", "Block": "0x1f0000", "Variable": "SystemRoot",
             "Value": r"C:\Windows"}),
        (0, {"PID": 600, "Process": "services.exe", "Block": "0x2f0000",
             "Variable": "COMPUTERNAME", "Value": HOSTNAME}),
        (0, {"PID": 4321, "Process": "evil.exe", "Block": "0x3f0000",
             "Variable": "COMPUTERNAME", "Value": "OTHER-HOST"}),
    ],
    "windows.pslist.PsList": [(0, _proc(p, pp, n, o, m)) for p, pp, n, o, m, _a, _c in _PROCS],
    "windows.psscan.PsScan": [(0, {**_proc(p, pp, n, o, m), "Offset(V)": o + 0x10})
                              for p, pp, n, o, m, _a, _c in _PROCS]
    + [(0, _proc(5555, 600, "gone.exe", 0xFFFF800000005000, 20,
                 ExitTime=_t(25)))],
    "windows.pstree.PsTree": [(d, _proc(p, pp, n, o, m, Audit=a or None, Cmd=c or None,
                                        Path=c.split(" -")[0] or None))
                              for d, (p, pp, n, o, m, a, c) in enumerate(_PROCS)],
    "windows.cmdline.CmdLine": [(0, {"PID": p, "Process": n, "Args": c or None})
                                for p, _pp, n, _o, _m, _a, c in _PROCS],
    "windows.netscan.NetScan": [
        (0, {"Offset": 0xE000_0001_0000, "Proto": "TCPv4", "LocalAddr": "10.0.0.5",
             "LocalPort": 49712, "ForeignAddr": "192.0.2.10", "ForeignPort": 443,
             "State": "ESTABLISHED", "PID": 4321, "Owner": "evil.exe", "Created": _t(31)}),
        (0, {"Offset": 0xE000_0001_0100, "Proto": "UDPv4", "LocalAddr": "0.0.0.0",
             "LocalPort": 5353, "ForeignAddr": "*", "ForeignPort": 0, "State": None,
             "PID": 600, "Owner": "services.exe", "Created": None}),
    ],
    "windows.dlllist.DllList": [
        (0, {"PID": 4321, "Process": "evil.exe", "Base": 0x7FF600000000, "Size": 0x20000,
             "Name": "evil.exe", "Path": r"C:\ProgramData\upd\evil.exe", "LoadCount": 65535,
             "LoadTime": _t(30), "File output": "Disabled"}),
        (0, {"PID": 4321, "Process": "evil.exe", "Base": 0x7FFA00000000, "Size": 0x1F0000,
             "Name": "ntdll.dll", "Path": r"C:\Windows\SYSTEM32\ntdll.dll", "LoadCount": 65535,
             "LoadTime": _t(30), "File output": "Disabled"}),
    ],
    "windows.malware.malfind.Malfind": [
        (0, {"PID": 4321, "Process": "evil.exe", "Start VPN": 0x1E0000, "End VPN": 0x1E0FFF,
             "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1,
             "PrivateMemory": 1, "File output": "Disabled", "Notes": None,
             "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00",
             "Disasm": "0x1e0000:\tdec\tebp"}),
        (0, {"PID": 600, "Process": "services.exe", "Start VPN": 0x2A0000, "End VPN": 0x2A0FFF,
             "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1,
             "PrivateMemory": 1, "File output": "Disabled", "Notes": None,
             "Hexdump": "fc 48 83 e4 f0 e8 c0 00 00 00 41 51 41 50 52 51",
             "Disasm": "0x2a0000:\tcld"}),
    ],
    "windows.svcscan.SvcScan": [
        (0, {"Offset": 0x1D0000_1000, "Order": 412, "PID": 4321, "Start": "SERVICE_AUTO_START",
             "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_OWN_PROCESS", "Name": "updsvc",
             "Display": "Update Service", "Binary": r"C:\ProgramData\upd\evil.exe",
             "Binary (Registry)": r"C:\ProgramData\upd\evil.exe", "Dll": None}),
    ],
    "windows.handles.Handles": [
        (0, {"PID": 4321, "Process": "evil.exe", "Offset": 0xFFFF9000_0000_1000,
             "HandleValue": 0x44, "Type": "File", "GrantedAccess": 0x120089,
             "Name": r"\Device\HarddiskVolume3\ProgramData\upd\config.dat"}),
    ],
    "windows.registry.hivelist.HiveList": [
        (0, {"Offset": 0xFFFFA000_0000_1000, "FileFullPath": r"\REGISTRY\MACHINE\SYSTEM",
             "File output": "Disabled"}),
        (0, {"Offset": 0xFFFFA000_0000_2000,
             "FileFullPath": r"\??\C:\Users\analyst\ntuser.dat", "File output": "Disabled"}),
    ],
    "windows.registry.userassist.UserAssist": [
        (0, {"Hive Offset": 0xFFFFA000_0000_2000, "Hive Name": r"\??\C:\Users\analyst\ntuser.dat",
             "Path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count",
             "Last Write Time": _t(40), "Type": "Key", "Name": r"C:\ProgramData\upd\evil.exe",
             "ID": None, "Count": 3, "Focus Count": 1, "Time Focused": "0:00:05.000000",
             "Last Updated": _t(29), "Raw Data": "00000000"}),
        (0, {"Hive Offset": 0xFFFFA000_0000_2000, "Hive Name": r"\??\C:\Users\analyst\ntuser.dat",
             "Path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count",
             "Last Write Time": _t(40), "Type": "Key", "Name": r"C:\Windows\notepad.exe",
             "ID": None, "Count": 1, "Focus Count": 1, "Time Focused": "0:00:01.000000",
             "Last Updated": _t(10), "Raw Data": "00000000"}),
    ],
}


def run_plugin(image: Path, plugin: str, *, symbol_dirs: list[Path], offline: bool,
               log_path: Path | None) -> Iterator[tuple[int, dict]]:
    name = Path(image).name.lower()
    CALLS.append((name, plugin))
    if log_path is not None:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"INFO fake volatility: plugin={plugin} image={name} offline={offline} "
                     f"symbol_dirs={len(symbol_dirs)}\n")
    if name == "nosymbols.mem":
        raise VolError("symbols", "unsatisfied requirements: plugins.X.kernel.symbol_table_name")
    if name == "nokernel.mem":
        raise VolError("no_kernel", "unsatisfied requirements: plugins.X.kernel.layer_name")
    if plugin not in ROWS:
        raise VolError("unknown_plugin", f"no volatility plugin named {plugin!r}")
    rows = ROWS[plugin]
    if name == "nohost.mem" and plugin == "windows.envars.Envars":
        rows = [r for r in rows if r[1]["Variable"] != "COMPUTERNAME"]
    try:
        for i, (depth, row) in enumerate(rows):
            if name == "halfbad.mem" and plugin in HALFBAD_PLUGINS and i == 1:
                raise VolError("plugin", "PagedInvalidAddressException: synthetic page fault at 0x1000")
            yield depth, dict(row)
    except GeneratorExit:
        CLOSED_EARLY.append((name, plugin))
        raise
