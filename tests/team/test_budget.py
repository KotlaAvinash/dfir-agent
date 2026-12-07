import pytest

from dfir.llm.fake import FakeModel
from dfir.llm.types import Turn
from dfir.team.budget import Budget, MeteredModel


def test_budget_tokens_and_cost():
    b = Budget(10_000_000, 25.0, {"m": (3.0, 15.0)})
    b.add("lead-1", "m", {"input_tokens": 1_000_000, "output_tokens": 100_000})
    t = b.totals()
    assert t["tokens"] == 1_100_000 and t["priced"] is True
    assert t["usd"] == pytest.approx(4.5)
    assert not b.exhausted()


def test_budget_counts_cache_tokens_on_input_side():
    b = Budget(10_000_000, 25.0, {"m": (2.0, 10.0)})
    b.add("x", "m", {"input_tokens": 100_000, "cache_read_input_tokens": 400_000,
                     "cache_creation_input_tokens": 500_000, "output_tokens": 0})
    assert b.totals()["tokens"] == 1_000_000
    assert b.totals()["usd"] == pytest.approx(2.0)


def test_budget_token_limit_without_prices():
    b = Budget(1000, 25.0, {})
    b.add("lead-1", "unknown", {"input_tokens": 600, "output_tokens": 400})
    assert b.totals()["priced"] is False and b.totals()["usd"] == 0.0
    assert b.exhausted()


def test_budget_cost_limit():
    b = Budget(10**9, 1.0, {"m": (3.0, 15.0)})
    b.add("lead-1", "m", {"input_tokens": 100_000, "output_tokens": 50_000})  # 0.3 + 0.75
    assert b.exhausted()


def test_budget_unpriced_model_never_hits_cost_limit():
    b = Budget(10**9, 0.0001, {"m": (3.0, 15.0)})
    b.add("a", "other", {"input_tokens": 1_000_000, "output_tokens": 1_000_000})
    assert not b.exhausted()


def test_budget_per_instance_and_missing_usage_keys():
    b = Budget(10**9, 25.0, {"m": (1.0, 1.0)})
    b.add("a", "m", {"input_tokens": 10})
    b.add("a", "m", {})
    b.add("b", "m", {"output_tokens": 5})
    pi = b.per_instance()
    assert pi["a"]["tokens"] == 10 and pi["b"]["tokens"] == 5


def test_metered_model_records_usage():
    turns = [Turn("a", usage={"input_tokens": 10, "output_tokens": 5}),
             Turn("b", usage={"input_tokens": 20, "output_tokens": 1})]
    fm = FakeModel(turns)
    b = Budget(10**9, 25.0, {})
    mm = MeteredModel(fm, b, "lead-1")
    assert mm.name == fm.name
    conv = mm.start("sys", [])
    assert conv.step(user_text="hi").text == "a"
    assert conv.step(user_text="again").text == "b"
    assert b.per_instance()["lead-1"]["tokens"] == 36
    assert conv.model_name is None  # FakeModel conversations carry no model_name
    assert b.per_instance()["lead-1"]["usd"] == 0.0 and b.totals()["priced"] is False
    conv.seed([])
    assert conv.drain_notes() == []


def test_budget_price_lookup_strips_provider_prefix():
    b = Budget(10**9, 25.0, {"claude-x": (3.0, 15.0)})
    b.add("x-1", "anthropic:claude-x", {"input_tokens": 1_000_000, "output_tokens": 100_000})
    assert b.totals()["priced"] is True and b.totals()["usd"] == pytest.approx(4.5)


def test_metered_model_prices_provider_prefixed_name():
    class Conv:
        model_name = "anthropic:claude-x"

        def step(self, user_text=None, tool_results=None):
            return Turn("x", usage={"input_tokens": 1_000_000, "output_tokens": 0})

        def seed(self, ex):
            pass

    class M:
        name = "fallback:lead"

        def start(self, system, tools):
            return Conv()

    b = Budget(10**9, 25.0, {"claude-x": (3.0, 15.0)})
    MeteredModel(M(), b, "i").start("s", []).step()
    assert b.totals()["priced"] is True and b.totals()["usd"] == pytest.approx(3.0)


def test_metered_model_uses_conversation_model_name_for_price():
    class Conv:
        model_name = "priced"

        def step(self, user_text=None, tool_results=None):
            return Turn("x", usage={"input_tokens": 1_000_000, "output_tokens": 0})

        def seed(self, ex):
            pass

        def drain_notes(self):
            return ["n"]

    class M:
        name = "fallback:lead"

        def start(self, system, tools):
            return Conv()

    b = Budget(10**9, 25.0, {"priced": (2.0, 8.0)})
    conv = MeteredModel(M(), b, "i").start("s", [])
    conv.step()
    assert b.totals()["usd"] == pytest.approx(2.0)
    assert conv.model_name == "priced" and conv.drain_notes() == ["n"]
