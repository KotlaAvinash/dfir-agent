import pytest

from dfir.llm.fake import FakeModel
from dfir.llm.router import Router
from dfir.llm.types import ModelError, Turn

YAML = """
roles:
  lead:
    - {provider: a, model: m1}
    - {provider: b, model: "${TEST_ALT_MODEL}", base_url_env: TEST_ALT_URL, api_key_env: TEST_ALT_KEY}
"""
OK = lambda: Turn("ok", [], "end", {})


class Failing:
    name = "failing"

    def start(self, system, tools):
        return self

    def step(self, user_text=None, tool_results=None):
        raise ModelError("boom")


@pytest.fixture
def ypath(tmp_path, monkeypatch):
    for v in ("TEST_ALT_MODEL", "TEST_ALT_URL", "TEST_ALT_KEY"):
        monkeypatch.delenv(v, raising=False)
    p = tmp_path / "models.yaml"
    p.write_text(YAML)
    return p


@pytest.fixture
def altenv(monkeypatch):
    monkeypatch.setenv("TEST_ALT_MODEL", "alt-m")
    monkeypatch.setenv("TEST_ALT_URL", "http://alt")
    monkeypatch.setenv("TEST_ALT_KEY", "k")


def test_router_falls_back_on_first_step_error(ypath, altenv):
    seen = {}
    def fb(cfg):
        seen.update(cfg)
        return FakeModel([OK()])
    r = Router(ypath, factories={"a": lambda cfg: Failing(), "b": fb})
    conv = r.for_role("lead").start("s", [])
    assert conv.step(user_text="x").text == "ok"
    assert conv.model_name == "fake"
    assert seen["model"] == "alt-m" and seen["base_url"] == "http://alt" and seen["api_key"] == "k"


def test_router_no_fallback_after_bound(ypath, altenv):
    a = FakeModel([OK(), ModelError("later")])
    b = FakeModel([OK()])
    conv = Router(ypath, factories={"a": lambda c: a, "b": lambda c: b}).for_role("lead").start("s", [])
    conv.step(user_text="1")
    with pytest.raises(ModelError, match="later"):
        conv.step(user_text="2")
    assert b.calls == []


def test_router_skips_entries_with_missing_env(ypath):
    called = []
    r = Router(ypath, factories={"a": lambda c: Failing(),
                                 "b": lambda c: called.append(c) or FakeModel([OK()])})
    with pytest.raises(ModelError) as e:
        r.for_role("lead").start("s", []).step(user_text="x")
    assert called == [] and "TEST_ALT_MODEL" in str(e.value)


def test_router_all_fail_lists_each_provider(ypath, altenv):
    r = Router(ypath, factories={"a": lambda c: Failing(), "b": lambda c: Failing()})
    with pytest.raises(ModelError) as e:
        r.for_role("lead").start("s", []).step(user_text="x")
    msg = str(e.value)
    assert "a: boom" in msg and "b: boom" in msg


def test_router_unknown_role(ypath):
    with pytest.raises(ModelError):
        Router(ypath, factories={}).for_role("nope")


def test_router_programming_errors_propagate(ypath, altenv):
    class Buggy(Failing):
        def step(self, user_text=None, tool_results=None):
            raise KeyError("bug")
    r = Router(ypath, factories={"a": lambda c: Buggy(), "b": lambda c: FakeModel([OK()])})
    with pytest.raises(KeyError):
        r.for_role("lead").start("s", []).step(user_text="x")
