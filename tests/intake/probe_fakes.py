"""Module-level fake openers for the spawned probe child (resolved by dotted name)."""
import time


def ok(path):
    return "WS01", "windows", ["NtfsFilesystem"]


def boom(path):
    raise RuntimeError("cannot open")


def slow(path):
    time.sleep(30)
    return None, None, []
