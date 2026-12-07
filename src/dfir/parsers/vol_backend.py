"""Volatility 3 library backend: run one plugin on a memory image and stream its rows.

Volatility is used as a library instead of through its CLI because the CLI's JSON
renderers buffer every row until the plugin ends, so a step killed on timeout would lose
everything. Here ``TreeGrid.populate`` runs in a daemon thread that feeds a bounded queue,
and ``run_plugin`` yields rows as they are produced.

``volatility3`` is imported inside functions only, because every pipeline step process
imports every parser module.

Every failure leaves ``run_plugin`` as a :class:`VolError` whose ``reason`` says what kind
of limitation it is (the pipeline steps turn it into a note, never an abort).
"""
from __future__ import annotations

import importlib
import logging
import os
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

REASONS = ("missing", "no_kernel", "symbols", "plugin", "unknown_plugin")
MAX_STR = 4096
QUEUE_SIZE = 1000
THREAD_NAME = "dfir-vol-populate"
_DETAIL_MAX = 1000
_PUT_POLL_S = 0.1
_JOIN_S = 2.0

_ROW, _DONE, _ERR = "row", "done", "err"


class VolError(Exception):
    """A Volatility run that could not produce (all) rows. ``reason`` is one of REASONS."""

    def __init__(self, reason: str, detail: object = "") -> None:
        self.reason = reason
        text = " ".join(str(detail).split())
        if len(text) > _DETAIL_MAX:
            text = text[:_DETAIL_MAX] + "…"
        self.detail = text
        super().__init__(reason, text)

    def __str__(self) -> str:
        return f"{self.reason}: {self.detail}" if self.detail else self.reason


class _Stop(Exception):
    """Raised inside the populate thread when the consumer has gone away."""


def classify_unsatisfied(paths: list[str]) -> str:
    """Map UnsatisfiedException config paths to a reason.

    ``…kernel.layer_name`` unsatisfied means no usable kernel/translation layer was found in
    the image; ``…kernel.symbol_table_name`` alone means the layer was found but the kernel
    symbols could not be obtained.
    """
    if any("layer_name" in p for p in paths):
        return "no_kernel"
    if any("symbol_table_name" in p for p in paths):
        return "symbols"
    return "plugin"


_absent_cls: type | None = None
_layer_data_cls: type | None = None


def _absent() -> type:
    global _absent_cls
    if _absent_cls is None:
        from volatility3.framework import interfaces

        _absent_cls = interfaces.renderers.BaseAbsentValue
    return _absent_cls


def _layer_data() -> type:
    global _layer_data_cls
    if _layer_data_cls is None:
        from volatility3.framework import renderers

        _layer_data_cls = renderers.LayerData
    return _layer_data_cls


def _layer_hex(v) -> str | None:
    """LayerData (e.g. malfind's Hexdump) -> its bytes as space-separated hex ("4d 5a 90 00"),
    at most MAX_STR characters' worth read; None when the layer cannot be read."""
    length = min(int(v.length), MAX_STR // 3 + 1)
    try:
        data = bytes(v.context.layers[v.layer_name].read(v.offset, length, True))
    except Exception:
        return None
    return " ".join(f"{b:02x}" for b in data)


def convert_value(v: object) -> object:
    """One TreeGrid cell -> a JSON-friendly value (datetimes stay datetimes, UTC-aware).

    bool and float pass through unchanged (JSON-native); other int subclasses (Hex, Bin)
    become plain int; LayerData becomes space-separated hex bytes.
    """
    if v is None or isinstance(v, _absent()):
        return None
    if isinstance(v, _layer_data()):
        s = _layer_hex(v)
        if s is None:
            return None
        return s[:MAX_STR] + "…" if len(s) > MAX_STR else s
    if isinstance(v, datetime):
        if v.tzinfo is None or v.tzinfo.utcoffset(v) is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)
    if isinstance(v, bool):
        return bool(v)
    if isinstance(v, int):
        return int(v)
    if isinstance(v, float):
        return float(v)
    if isinstance(v, (bytes, bytearray)):
        s = bytes(v).hex()
    else:
        s = str(v)
    if len(s) > MAX_STR:
        s = s[:MAX_STR] + "…"
    return s


def load_backend(spec: str) -> Callable:
    """Import ``"module:function"``; VolError("missing") naming the spec if that fails."""
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise VolError("missing", f"volatility backend {spec!r} is not 'module:function'")
    try:
        module = importlib.import_module(module_name)
        fn = getattr(module, attr)
    except Exception as e:  # ImportError, AttributeError, or an error while importing
        raise VolError("missing", f"cannot load volatility backend {spec!r}: {type(e).__name__}: {e}") from e
    if not callable(fn):
        raise VolError("missing", f"volatility backend {spec!r} is not callable")
    return fn


def _exc_text(e: BaseException) -> str:
    msg = str(e)
    return f"{type(e).__name__}: {msg}" if msg else type(e).__name__


def _to_vol_error(e: BaseException, exceptions_mod) -> VolError:
    if isinstance(e, VolError):
        return e
    if isinstance(e, exceptions_mod.UnsatisfiedException):
        paths = [str(p) for p in e.unsatisfied]
        return VolError(classify_unsatisfied(paths), "unsatisfied requirements: " + ", ".join(sorted(paths)))
    return VolError("plugin", _exc_text(e))


def _no_progress(progress: float, description: str | None = None) -> None:
    return None


def _null_file_handler(interfaces_mod):
    """A plugin file handler that discards whatever a plugin tries to write."""
    import io

    class _Discard(io.BytesIO, interfaces_mod.plugins.FileHandlerInterface):
        def __init__(self, filename: str) -> None:
            io.BytesIO.__init__(self)
            interfaces_mod.plugins.FileHandlerInterface.__init__(self, filename)

        def close(self):
            io.BytesIO.close(self)

    return _Discard


def run_plugin(
    image: Path,
    plugin: str,
    *,
    symbol_dirs: list[Path],
    offline: bool,
    log_path: Path | None,
) -> Iterator[tuple[int, dict]]:
    """Run Volatility plugin ``plugin`` (e.g. ``"windows.pslist.PsList"``) on ``image``.

    Yields ``(depth, {column: value})`` while the plugin runs (depth 0 = top-level row).
    Raises only :class:`VolError`. Closing the generator early stops the worker thread at
    its next row.
    """
    try:
        import volatility3.plugins
        import volatility3.symbols
        from volatility3 import framework
        from volatility3.framework import automagic, constants, contexts, exceptions, interfaces, plugins
        from volatility3.framework.automagic import stacker
        from volatility3.framework.configuration import requirements

        framework.require_interface_version(2, 0, 0)
    except Exception as e:
        raise VolError("missing", f"volatility3 is not usable: {_exc_text(e)}") from e

    vlog = logging.getLogger("volatility3")
    handler: logging.Handler | None = None
    old_level = vlog.level
    if log_path is not None:
        try:
            Path(log_path).parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(log_path, encoding="utf-8")
        except OSError as e:
            raise VolError("plugin", f"cannot open volatility log {log_path}: {_exc_text(e)}") from e
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s"))
        vlog.addHandler(handler)
        if vlog.level == logging.NOTSET or vlog.level > logging.INFO:
            vlog.setLevel(logging.INFO)

    stop = threading.Event()
    worker: threading.Thread | None = None
    try:
        try:
            constants.OFFLINE = bool(offline)
            front = [os.path.abspath(str(p)) for p in symbol_dirs]
            volatility3.symbols.__path__ = front + [
                p for p in volatility3.symbols.__path__ if p not in front
            ]

            framework.import_files(volatility3.plugins, True)
            plugin_list = framework.list_plugins()
            plugin_cls = plugin_list.get(plugin)
            if plugin_cls is None:
                raise VolError("unknown_plugin", f"no volatility plugin named {plugin!r}")

            ctx = contexts.Context()
            try:
                location = requirements.URIRequirement.location_from_file(str(image))
            except ValueError as e:
                raise VolError("plugin", f"cannot open memory image: {e}") from e
            ctx.config["automagic.LayerStacker.single_location"] = location

            automagics = automagic.choose_automagic(automagic.available(ctx), plugin_cls)
            # choose_os_stackers reads the OS from "volatility3.plugins.<os>..." (a plugin from
            # another package would be filtered by an unrelated module name, or raise
            # IndexError); without it every stacker is tried
            if plugin_cls.__module__.startswith("volatility3.plugins."):
                ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(plugin_cls)

            constructed = plugins.construct_plugin(
                ctx,
                automagics,
                plugin_cls,
                "plugins",
                _no_progress,
                _null_file_handler(interfaces),
            )
            grid = constructed.run()
            columns = [c.name for c in grid.columns]
        except VolError:
            raise
        except Exception as e:
            raise _to_vol_error(e, exceptions) from e

        q: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)

        def put(item) -> bool:
            while not stop.is_set():
                try:
                    q.put(item, timeout=_PUT_POLL_S)
                    return True
                except queue.Full:
                    continue
            return False

        def visitor(node, accumulator):
            if stop.is_set():
                raise _Stop()
            row = {name: convert_value(v) for name, v in zip(columns, node.values)}
            if not put((_ROW, (max(node.path_depth - 1, 0), row))):
                raise _Stop()
            return accumulator

        def produce() -> None:
            try:
                grid.populate(visitor, None)
            except _Stop:
                return
            except BaseException as e:  # handed to the consumer, re-raised there as VolError
                put((_ERR, e))
                return
            put((_DONE, None))

        worker = threading.Thread(target=produce, name=THREAD_NAME, daemon=True)
        worker.start()
        while True:
            kind, payload = q.get()
            if kind == _ROW:
                yield payload
            elif kind == _DONE:
                return
            elif isinstance(payload, VolError):
                raise payload
            else:
                raise _to_vol_error(payload, exceptions) from payload
    finally:
        stop.set()
        if worker is not None and worker.is_alive():
            worker.join(_JOIN_S)
        if handler is not None:
            vlog.removeHandler(handler)
            vlog.setLevel(old_level)
            handler.close()
