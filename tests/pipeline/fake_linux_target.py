"""A fake Linux image for the linux_disk pipeline test.

The real ``dissect_linux`` and ``extract_triage_linux`` steps run in spawned worker processes,
where a test's monkeypatch does not reach. The worker imports the module of the parser it is
given, so importing this module registers subclasses of the real steps under the real names; each
swaps dissect's ``Target`` for :class:`FakeLinuxTarget` (in its own process) and then runs the real
step unchanged. Importing it in the test process overrides the registry too: the test saves and
restores the real entries around it (``monkeypatch.setitem``).
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from types import SimpleNamespace

from dfir.parsers import dissect_windows as dw
from dfir.parsers.dissect_linux import DissectLinux
from dfir.parsers.extract_triage import ExtractTriageLinux
from dfir.pipeline.base import register

T0 = 1709287200.0  # 2024-03-01T10:00:00Z
AUTH_LOG = b"Mar  1 10:00:00 linhost sshd[42]: Accepted publickey for bob from 192.0.2.10\n"


class _Rec:
    def __init__(self, d):
        self.d = d

    def _asdict(self):
        return dict(self.d)


class _Node:
    """Minimal dissect-like path: name, is_dir, iterdir, open, stat."""

    def __init__(self, name, children=None, data=None):
        self.name, self.children, self.data = name, children, data

    def is_dir(self):
        return self.children is not None

    def iterdir(self):
        return iter(self.children.values())

    def open(self, mode="rb"):
        return io.BytesIO(self.data)

    def stat(self):
        return SimpleNamespace(st_size=len(self.data or b""), st_mtime=T0, st_atime=T0, st_ctime=T0)


def _root() -> _Node:
    log = _Node("log", {"auth.log": _Node("auth.log", None, AUTH_LOG)})
    return _Node("/", {"var": _Node("var", {"log": log})})


def _authlog(**_kw):
    yield _Rec({"ts": datetime(2024, 3, 1, 10, 0, tzinfo=timezone.utc), "service": "sshd", "pid": 42,
                "message": "Accepted publickey for bob from 192.0.2.10", "source": "/var/log/auth.log"})


class FakeLinuxTarget:
    os = "linux"
    hostname = "linhost"
    plugins = {"authlog": _authlog}

    @classmethod
    def open(cls, path):
        t = cls()
        t.fs = SimpleNamespace(path=lambda p: _root())
        return t

    def __getattr__(self, attr):
        from dissect.target.exceptions import PluginNotFoundError
        raise PluginNotFoundError(f"Can't find plugin with function `{attr}`")

    def get_function(self, name):
        if name not in self.plugins:
            from dissect.target.exceptions import PluginNotFoundError
            raise PluginNotFoundError(f"Can't find plugin with function `{name}`")
        return object(), self.plugins[name]


@register
class FakeTargetDissectLinux(DissectLinux):
    name = "dissect_linux"

    def run(self, item, ctx):
        dw.Target = FakeLinuxTarget  # this worker process only
        return super().run(item, ctx)


@register
class FakeTargetExtractTriageLinux(ExtractTriageLinux):
    name = "extract_triage_linux"

    def run(self, item, ctx):
        dw.Target = FakeLinuxTarget  # this worker process only
        return super().run(item, ctx)
