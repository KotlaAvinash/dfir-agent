import pytest

from dfir.llm.fake import FakeModel, FunctionModel
from dfir.llm.router import Router
from dfir.llm.types import ModelError, ToolSpec, Turn
from dfir.team.models import RouterModels, StaticModels


def test_function_model_passes_state():
    seen = []
    tools = [ToolSpec("t", "d", {"type": "object"})]

    def fn(state):
        seen.append(state)
        return Turn(f"s{state.step}")

    m = FunctionModel(fn)
    assert m.name == "fake-fn"
    conv = m.start("SYS", tools)
    assert conv.step(user_text="hello").text == "s1"
    assert conv.step(tool_results=[]).text == "s2"
    assert seen[0].system == "SYS" and seen[0].tools == tools
    assert seen[0].user_text == "hello" and seen[0].tool_results is None
    assert seen[0].history == [] and seen[0].step == 1
    assert [t.text for t in seen[1].history] == ["s1"] and seen[1].step == 2
    assert len(m.conversations) == 1 and m.conversations[0].system == "SYS"
    assert len(m.conversations[0].calls) == 2
    m.start("other", [])
    assert len(m.conversations) == 2


def test_function_model_raises_exceptions():
    def fn(state):
        if state.step == 1:
            return ModelError("returned")
        raise ModelError("raised")

    conv = FunctionModel(fn).start("s", [])
    with pytest.raises(ModelError, match="returned"):
        conv.step(user_text="x")
    with pytest.raises(ModelError, match="raised"):
        conv.step(user_text="x")


def test_function_model_seed_records_only():
    m = FunctionModel(lambda s: Turn("ok"))
    conv = m.start("s", [])
    conv.seed([])
    assert conv.step(user_text="x").text == "ok"
    assert conv.history[0].text == "ok" and len(conv.seeded) == 1


def test_static_models_lookup_chain():
    lead, spec, dflt = FakeModel([]), FakeModel([]), FakeModel([])
    sm = StaticModels({"lead": lead, "specialist": spec}, default=dflt)
    assert sm.model("lead") is lead
    assert sm.model("specialist-eventlogs") is spec
    assert sm.model("reviewer") is lead  # falls to lead before the default
    assert StaticModels({"reviewer": spec}, default=dflt).model("examiner") is dflt
    assert sm.voters("lead") == [lead]
    v = [FakeModel([]), FakeModel([])]
    assert StaticModels(default=dflt, voters=v).voters("reviewer") == v
    assert sm.prices() == {}
    assert StaticModels(default=dflt, prices={"m": (1.0, 2.0)}).prices() == {"m": (1.0, 2.0)}
    with pytest.raises(ModelError):
        StaticModels().model("lead")


YAML = """
roles:
  lead:
    - {provider: fake, model: lead-m, price_in: 3.0, price_out: 15.0}
  specialist:
    - {provider: fake, model: spec-m}
"""


def _router(tmp_path, text=YAML):
    p = tmp_path / "models.yaml"
    p.write_text(text, encoding="utf-8")
    made = []

    def factory(cfg):
        made.append(cfg["model"])
        return FakeModel([Turn(cfg["model"])])

    return Router(p, factories={"fake": factory}), made


def test_router_models_falls_back_to_lead(tmp_path):
    r, made = _router(tmp_path, "roles:\n  lead:\n    - {provider: fake, model: lead-m}\n")
    rm = RouterModels(r)
    conv = rm.model("reviewer").start("s", [])
    assert conv.step(user_text="x").text == "lead-m"
    assert rm.voters("reviewer")[0].role == "lead"
    assert rm.prices() == {}
    with pytest.raises(ModelError):
        RouterModels(Router(_empty(tmp_path), factories={})).model("lead")


def _empty(tmp_path):
    p = tmp_path / "empty.yaml"
    p.write_text("roles: {}\n", encoding="utf-8")
    return p


def test_router_models_base_role_chain(tmp_path):
    r, _ = _router(tmp_path)
    rm = RouterModels(r)
    assert rm.model("specialist-eventlogs").role == "specialist"
    assert rm.model("lead").role == "lead"
    assert rm.voters("specialist-eventlogs-2")[0].role == "specialist"
    assert rm.prices() == {"lead-m": (3.0, 15.0)}
