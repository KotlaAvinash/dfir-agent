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


def test_router_midrun_error_propagates_when_no_next_model(ypath):
    a = FakeModel([OK(), ModelError("later")])
    conv = Router(ypath, factories={"a": lambda c: a}).for_role("lead").start("s", [])
    conv.step(user_text="1")
    with pytest.raises(ModelError, match="later"):
        conv.step(user_text="2")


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


def test_midrun_failure_switches_model_once(ypath, altenv):
    from dfir.llm.types import ToolCall, ToolResult
    call_turn = Turn("t", [ToolCall("c1", "sql", {})], "tool_use", {})
    a = FakeModel([call_turn, ModelError("down")])
    b = FakeModel([OK(), ModelError("down too")])
    conv = Router(ypath, factories={"a": lambda c: a, "b": lambda c: b}).for_role("lead").start("s", [])
    conv.step(user_text="go")
    t = conv.step(tool_results=[ToolResult("c1", "rows")])
    assert t.text == "ok" and conv.model_name == "fake"
    assert b.calls == [{"user_text": None, "tool_results": [ToolResult("c1", "rows")]}]
    seeded = b.seeded[0]
    assert [e.user_text for e in seeded] == ["go"] and seeded[0].turn is call_turn
    notes = conv.drain_notes()
    assert len(notes) == 1 and "switched" in notes[0] and "thinking" in notes[0]
    assert conv.drain_notes() == []
    with pytest.raises(ModelError, match="down too"):  # only one switch per run
        conv.step(user_text="again")


def test_switch_note_same_model_keeps_thinking(ypath, altenv):
    a = FakeModel([OK(), ModelError("down")])
    b = FakeModel([OK()])
    conv = Router(ypath, factories={"a": lambda c: a, "b": lambda c: b}).for_role("lead").start("s", [])
    conv.step(user_text="1")
    conv.step(user_text="2")
    (note,) = conv.drain_notes()
    assert "preserved" in note and "dropped" not in note


PRICED = """
roles:
  lead:
    - {provider: a, model: m1, price_in: 3.0, price_out: 15.0}
    - {provider: b, model: m2}
  reviewer:
    - {provider: a, model: m3, price_in: 1.0}
voters:
  - {provider: a, model: v0, price_in: 1.0, price_out: 5.0}
  - {provider: a, model: v1}
  - {provider: a, model: v2, price_in: 2.0, price_out: 10.0}
"""


def _ypath2(tmp_path, text):
    p = tmp_path / "models2.yaml"
    p.write_text(text)
    return p


def test_prices_from_entries(tmp_path):
    r = Router(_ypath2(tmp_path, PRICED), factories={})
    assert r.prices() == {"m1": (3.0, 15.0), "v0": (1.0, 5.0), "v2": (2.0, 10.0)}


def test_voter_models_round_robin_rotation(tmp_path):
    opened = []

    def fa(cfg):
        opened.append(cfg["model"])
        return FakeModel([OK()])

    r = Router(_ypath2(tmp_path, PRICED), factories={"a": fa})
    voters = r.voter_models("lead")
    assert len(voters) == 3
    for v in voters:
        v.start("s", []).step(user_text="x")
    assert opened == ["v0", "v1", "v2"]  # model i tries entry i first
    assert [v.role for v in voters] == ["voter0", "voter1", "voter2"]
    assert [[e["model"] for e in v._entries] for v in voters] == [
        ["v0", "v1", "v2"], ["v1", "v2", "v0"], ["v2", "v0", "v1"]]


def test_voter_models_default_role_list(ypath):
    r = Router(ypath, factories={})
    voters = r.voter_models("lead")
    assert len(voters) == 1 and voters[0].role == "lead"
