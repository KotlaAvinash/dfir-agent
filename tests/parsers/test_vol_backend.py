from __future__ import annotations

import random
import threading
import time
from datetime import datetime, timezone

import pytest
from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints

from dfir.parsers import vol_backend as vb
from dfir.parsers.vol_backend import VolError, classify_unsatisfied, convert_value, load_backend, run_plugin


# --- fake Volatility plugins (no requirements, so construct_plugin succeeds on any file) ---

class _FakeState:
    produced = 0


class FakeRows(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return []

    def _gen(self):
        yield 0, (4, "System", format_hints.Hex(0x10), renderers.NotApplicableValue())
        yield 1, (100, "child.exe", format_hints.Hex(0x20), datetime(2026, 1, 2, 3, 4, 5))
        yield 0, (200, "other.exe", format_hints.Hex(0x30), renderers.UnreadableValue())

    def run(self):
        return renderers.TreeGrid(
            [("PID", int), ("Name", str), ("Offset", format_hints.Hex), ("Created", datetime)],
            self._gen(),
        )


class FakeMany(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return []

    def _gen(self):
        for i in range(50_000):
            _FakeState.produced += 1
            yield 0, (i,)

    def run(self):
        return renderers.TreeGrid([("N", int)], self._gen())


class FakeBoom(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return []

    def _gen(self):
        yield 0, (1,)
        raise ValueError("synthetic page fault at 0x1000")

    def run(self):
        return renderers.TreeGrid([("N", int)], self._gen())


def _name(cls) -> str:
    return f"{cls.__module__}.{cls.__name__}"


@pytest.fixture(autouse=True)
def _volatility_globals(tmp_path, monkeypatch):
    """run_plugin changes process-wide Volatility state: restore it after each test, and keep
    Volatility's cache in the test's tmp_path instead of the user's cache folder."""
    import volatility3.symbols
    from volatility3.framework import constants

    monkeypatch.setattr(volatility3.symbols, "__path__", list(volatility3.symbols.__path__))
    monkeypatch.setattr(constants, "OFFLINE", constants.OFFLINE)
    cache = tmp_path / "volatility_cache"
    cache.mkdir()
    monkeypatch.setattr(constants, "CACHE_PATH", str(cache))


@pytest.fixture
def img(tmp_path):
    p = tmp_path / "small.mem"
    p.write_bytes(b"\x00" * 4096)
    return p


# --- brief tests ---

def test_classify_unsatisfied():
    assert classify_unsatisfied(["plugins.PsList.kernel.layer_name"]) == "no_kernel"
    assert classify_unsatisfied(["plugins.PsList.kernel.symbol_table_name"]) == "symbols"
    assert classify_unsatisfied(["plugins.X.foo"]) == "plugin"
    # a missing layer explains missing symbols too
    assert classify_unsatisfied(["plugins.Info.kernel.symbol_table_name",
                                 "plugins.Info.kernel.layer_name"]) == "no_kernel"


def test_convert_value():
    assert convert_value(renderers.NotApplicableValue()) is None
    assert convert_value(renderers.UnreadableValue()) is None
    assert convert_value(renderers.UnparsableValue()) is None
    assert convert_value(renderers.NotAvailableValue()) is None
    h = convert_value(format_hints.Hex(255))
    assert h == 255 and type(h) is int
    assert type(convert_value(format_hints.Bin(5))) is int
    assert convert_value(True) is True
    d = convert_value(datetime(2026, 1, 2, 3, 4, 5))
    assert d.tzinfo is not None and d.utcoffset().total_seconds() == 0
    assert d == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert convert_value(b"\x01\xff") == "01ff"
    assert convert_value(format_hints.HexBytes(b"\x0a\x0b")) == "0a0b"
    assert convert_value(None) is None
    assert convert_value("abc") == "abc"
    long = convert_value("x" * 5000)
    assert len(long) == 4097 and long.endswith("…")


def test_unknown_plugin_name(img):
    with pytest.raises(VolError) as ei:
        next(run_plugin(img, "windows.nope.Nope", symbol_dirs=[], offline=True, log_path=None))
    assert ei.value.reason == "unknown_plugin"
    assert "windows.nope.Nope" in str(ei.value)
    assert "\n" not in str(ei.value)


def test_run_plugin_on_junk_file_classifies_no_kernel(tmp_path):
    junk = tmp_path / "junk.mem"
    junk.write_bytes(random.Random(1234).randbytes(1024 * 1024))
    log = tmp_path / "vol.log"
    with pytest.raises(VolError) as ei:
        list(run_plugin(junk, "windows.info.Info", symbol_dirs=[], offline=True, log_path=log))
    assert ei.value.reason == "no_kernel"
    assert "\n" not in str(ei.value)
    assert log.exists()


def test_load_backend():
    assert load_backend("dfir.parsers.vol_backend:run_plugin") is run_plugin
    with pytest.raises(VolError) as ei:
        load_backend("nope.mod:fn")
    assert ei.value.reason == "missing"
    assert "nope.mod:fn" in str(ei.value)
    for bad in ("dfir.parsers.vol_backend:nope", "no_colon_here"):
        with pytest.raises(VolError) as ei:
            load_backend(bad)
        assert ei.value.reason == "missing"


# --- streaming behaviour (fake plugins) ---

def test_run_plugin_streams_converted_rows_with_depth(img, tmp_path):
    log = tmp_path / "vol.log"
    rows = list(run_plugin(img, _name(FakeRows), symbol_dirs=[tmp_path], offline=True, log_path=log))
    assert [d for d, _ in rows] == [0, 1, 0]
    assert rows[0][1] == {"PID": 4, "Name": "System", "Offset": 16, "Created": None}
    assert type(rows[0][1]["Offset"]) is int
    assert rows[1][1]["Created"] == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert log.exists()


def test_symbol_dirs_prepended_once(img, tmp_path):
    import volatility3.symbols

    sym = tmp_path / "syms"
    sym.mkdir()
    for _ in range(2):
        list(run_plugin(img, _name(FakeRows), symbol_dirs=[sym], offline=True, log_path=None))
    path = list(volatility3.symbols.__path__)
    assert path[0] == str(sym.resolve())
    assert path.count(str(sym.resolve())) == 1


def test_log_handler_removed_afterwards(img, tmp_path):
    import logging

    before = list(logging.getLogger("volatility3").handlers)
    level = logging.getLogger("volatility3").level
    list(run_plugin(img, _name(FakeRows), symbol_dirs=[], offline=True, log_path=tmp_path / "v.log"))
    assert logging.getLogger("volatility3").handlers == before
    assert logging.getLogger("volatility3").level == level


def test_early_close_stops_producer(img):
    _FakeState.produced = 0
    gen = run_plugin(img, _name(FakeMany), symbol_dirs=[], offline=True, log_path=None)
    depth, row = next(gen)
    assert row == {"N": 0}
    gen.close()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and any(
        t.name == vb.THREAD_NAME and t.is_alive() for t in threading.enumerate()
    ):
        time.sleep(0.05)
    assert not any(t.name == vb.THREAD_NAME and t.is_alive() for t in threading.enumerate())
    # bounded queue: the producer never ran far ahead of the consumer
    assert _FakeState.produced < 50_000


def test_exception_in_plugin_thread_is_plugin_error(img):
    gen = run_plugin(img, _name(FakeBoom), symbol_dirs=[], offline=True, log_path=None)
    assert next(gen) == (0, {"N": 1})
    with pytest.raises(VolError) as ei:
        next(gen)
    assert ei.value.reason == "plugin"
    assert "synthetic page fault" in str(ei.value)


def test_os_stackers_chosen_only_for_volatility_plugins(img, monkeypatch):
    """choose_os_stackers reads the OS from "volatility3.plugins.<os>...": a plugin from another
    package (even with a dotted module path of 3+ parts) must not be filtered by it."""
    from volatility3.framework.automagic import stacker

    called = []
    orig = stacker.choose_os_stackers
    monkeypatch.setattr(stacker, "choose_os_stackers", lambda cls: called.append(cls) or orig(cls))
    outside = type("FakeOutside", (FakeRows,), {"__module__": "dfirtest.windows.outside"})
    assert len(list(run_plugin(img, _name(outside), symbol_dirs=[], offline=True,
                               log_path=None))) == 3
    assert called == []
    with pytest.raises(VolError):
        list(run_plugin(img, "windows.info.Info", symbol_dirs=[], offline=True, log_path=None))
    assert [c.__name__ for c in called] == ["Info"]


def test_convert_value_layer_data_is_spaced_hex():
    class _Layer:
        def read(self, offset, length, pad=False):
            return (b"MZ\x90\x00" + b"\x00" * 10_000)[offset:offset + length]

    class _Ctx:
        layers = {"mem": _Layer()}

    v = renderers.LayerData(context=_Ctx(), layer_name="mem", offset=0, length=4)
    assert convert_value(v) == "4d 5a 90 00"
    big = convert_value(renderers.LayerData(context=_Ctx(), layer_name="mem", offset=0,
                                            length=10_000))
    assert big.startswith("4d 5a 90 00 00") and len(big) <= vb.MAX_STR + 1


def test_missing_image_is_vol_error(tmp_path):
    with pytest.raises(VolError) as ei:
        list(run_plugin(tmp_path / "absent.mem", _name(FakeRows), symbol_dirs=[], offline=True, log_path=None))
    assert ei.value.reason == "plugin"
