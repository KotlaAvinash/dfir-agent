import json
from types import SimpleNamespace as NS

import anthropic
import httpx2 as httpx
import pytest

from dfir.llm.anthropic_backend import AnthropicModel
from dfir.llm.openai_backend import OpenAICompatModel
from dfir.llm.fake import FakeModel
from dfir.llm.types import ModelError, ToolResult, ToolSpec, Turn

SQL_SPEC = ToolSpec("sql", "run sql", {"type": "object", "properties": {"query": {"type": "string"}}})


def canned(stop_reason="end_turn", text=None, tool=None, tool_id="tu_1", usage=(5, 7)):
    content = [NS(type="thinking", thinking="hmm", signature="sig")]
    if text is not None:
        content.append(NS(type="text", text=text))
    if tool is not None:
        content.append(NS(type="tool_use", id=tool_id, name=tool[0], input=tool[1]))
    return NS(content=content, stop_reason=stop_reason,
              usage=NS(input_tokens=usage[0], output_tokens=usage[1]))


class StubAnthropic:
    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.beta = NS(messages=NS(create=self._create))

    def _create(self, **kw):
        self.requests.append({**kw, "messages": list(kw["messages"])})
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_anthropic_request_shape():
    resp = canned(stop_reason="tool_use", tool=("sql", {"query": "select 1"}))
    stub = StubAnthropic([resp])
    conv = AnthropicModel("claude-opus-5-5", client=stub).start("sys", [SQL_SPEC])
    t = conv.step(user_text="go")
    req = stub.requests[0]
    assert req["model"] == "claude-opus-5-5" and req["max_tokens"] == 16000
    assert req["thinking"] == {"type": "adaptive"} and req["fallbacks"] == "default"
    assert req["output_config"] == {"effort": "high"}
    assert "server-side-fallback-2026-07-01" in req["betas"]
    assert req["system"] == "sys"
    assert req["tools"] == [{"name": "sql", "description": "run sql", "input_schema": SQL_SPEC.input_schema}]
    for banned in ("temperature", "top_p", "top_k", "tool_choice"):
        assert banned not in req
    assert t.stop == "tool_use" and t.tool_calls[0].arguments == {"query": "select 1"}
    assert t.tool_calls[0].id == "tu_1"
    assert t.usage == {"input_tokens": 5, "output_tokens": 7,
                       "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}


def test_anthropic_history_keeps_assistant_content_verbatim():
    r1 = canned(stop_reason="tool_use", text="thinking out loud", tool=("sql", {"query": "q"}))
    r2 = canned(text="done")
    stub = StubAnthropic([r1, r2])
    conv = AnthropicModel("m", client=stub).start("s", [SQL_SPEC])
    conv.step(user_text="go")
    conv.step(tool_results=[ToolResult("tu_1", "ok")])
    msgs = stub.requests[1]["messages"]
    assert msgs[1] == {"role": "assistant", "content": r1.content}
    assert msgs[1]["content"] is r1.content  # same object, untouched thinking block


def test_anthropic_tool_results_in_single_user_message():
    r1 = canned(stop_reason="tool_use", tool=("sql", {"query": "q"}))
    r1.content.append(NS(type="tool_use", id="tu_2", name="sql", input={"query": "r"}))
    stub = StubAnthropic([r1, canned(text="x")])
    conv = AnthropicModel("m", client=stub).start("s", [SQL_SPEC])
    t = conv.step(user_text="go")
    assert [c.id for c in t.tool_calls] == ["tu_1", "tu_2"]
    conv.step(tool_results=[ToolResult("tu_1", "a"), ToolResult("tu_2", "b", is_error=True)])
    last = stub.requests[1]["messages"][-1]
    assert last["role"] == "user" and len(stub.requests[1]["messages"]) == 3
    assert last["content"] == [
        {"type": "tool_result", "tool_use_id": "tu_1", "content": "a", "is_error": False},
        {"type": "tool_result", "tool_use_id": "tu_2", "content": "b", "is_error": True}]


def test_anthropic_stop_reason_mapping_and_text():
    stub = StubAnthropic([canned("end_turn", text="a"), canned("max_tokens", text="b"),
                          canned("refusal", text="no")])
    conv = AnthropicModel("m", client=stub).start("s", [])
    assert conv.step(user_text="1").stop == "end"
    assert conv.step(user_text="2").stop == "max_tokens"
    t = conv.step(user_text="3")
    assert t.stop == "refusal" and t.tool_calls == []


def test_anthropic_pause_turn_auto_resends():
    p = canned("pause_turn", text="part1 ", usage=(1, 2))
    stub = StubAnthropic([p, canned("end_turn", text="part2", usage=(3, 4))])
    conv = AnthropicModel("m", client=stub).start("s", [])
    t = conv.step(user_text="go")
    assert len(stub.requests) == 2
    assert stub.requests[1]["messages"][-1] == {"role": "assistant", "content": p.content}
    assert t.stop == "end" and t.text == "part1 part2"
    assert t.usage["input_tokens"] == 4 and t.usage["output_tokens"] == 6


def test_anthropic_string_input_is_parsed():
    stub = StubAnthropic([canned("tool_use", tool=("sql", '{"query": "z"}'))])
    t = AnthropicModel("m", client=stub).start("s", []).step(user_text="go")
    assert t.tool_calls[0].arguments == {"query": "z"}


def test_anthropic_errors_wrapped():
    req = httpx.Request("POST", "http://x")
    status = anthropic.APIStatusError("boom", response=httpx.Response(500, request=req), body=None)
    conn = anthropic.APIConnectionError(request=req)
    for exc, needle in ((status, "500"), (conn, "APIConnectionError")):
        conv = AnthropicModel("m", client=StubAnthropic([exc])).start("s", [])
        with pytest.raises(ModelError, match=needle):
            conv.step(user_text="go")


# ---------------- OpenAI-compatible ----------------

def oai_resp(content=None, tool_calls=None, finish="stop", usage=(3, 4)):
    msg = NS(content=content, tool_calls=tool_calls)
    return NS(choices=[NS(message=msg, finish_reason=finish)],
              usage=NS(prompt_tokens=usage[0], completion_tokens=usage[1]))


def oai_call(id, name, args):
    return NS(id=id, type="function", function=NS(name=name, arguments=args))


class StubOpenAI:
    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kw):
        self.requests.append({**kw, "messages": list(kw["messages"])})
        return self.responses.pop(0)


def test_openai_native_tool_call_roundtrip():
    stub = StubOpenAI([
        oai_resp(tool_calls=[oai_call("c1", "sql", '{"query": "select 1"}')], finish="tool_calls"),
        oai_resp(content="done")])
    conv = OpenAICompatModel("m", "http://x", "k", client=stub).start("sys", [SQL_SPEC])
    t = conv.step(user_text="go")
    req = stub.requests[0]
    assert req["tools"] == [{"type": "function", "function": {
        "name": "sql", "description": "run sql", "parameters": SQL_SPEC.input_schema}}]
    assert t.stop == "tool_use" and t.tool_calls[0].arguments == {"query": "select 1"}
    assert t.usage == {"input_tokens": 3, "output_tokens": 4}
    t2 = conv.step(tool_results=[ToolResult("c1", "rows")])
    msgs = stub.requests[1]["messages"]
    assert msgs[2]["role"] == "assistant" and msgs[2]["tool_calls"][0]["id"] == "c1"
    assert msgs[3] == {"role": "tool", "tool_call_id": "c1", "content": "rows"}
    assert t2.stop == "end" and t2.text == "done"


def test_openai_invalid_arguments_json_does_not_crash():
    stub = StubOpenAI([oai_resp(tool_calls=[oai_call("c1", "sql", "{not json")], finish="tool_calls")])
    t = OpenAICompatModel("m", "u", "k", client=stub).start("s", [SQL_SPEC]).step(user_text="go")
    assert t.tool_calls[0].arguments == {"_raw": "{not json"}


def test_openai_finish_reason_mapping():
    stub = StubOpenAI([oai_resp("a", finish="length"), oai_resp("", finish="content_filter")])
    conv = OpenAICompatModel("m", "u", "k", client=stub).start("s", [])
    assert conv.step(user_text="1").stop == "max_tokens"
    assert conv.step(user_text="2").stop == "refusal"


def test_openai_json_mode_parses_fenced_block():
    block = 'sure\n```json\n{"tool_calls":[{"name":"sql","arguments":{"query":"select 2"}}]}\n```'
    stub = StubOpenAI([oai_resp(block), oai_resp('```json\n{"final":"all done"}\n```'),
                       oai_resp("just prose")])
    conv = OpenAICompatModel("m", "u", "k", tool_mode="json", client=stub).start("sys", [SQL_SPEC])
    t = conv.step(user_text="go")
    req = stub.requests[0]
    assert "tools" not in req and "sql" in req["messages"][0]["content"]
    assert t.stop == "tool_use" and t.tool_calls[0].arguments == {"query": "select 2"}
    t2 = conv.step(tool_results=[ToolResult(t.tool_calls[0].id, "rows")])
    assert t2.stop == "end" and t2.text == "all done"
    t3 = conv.step(user_text="more")
    assert t3.stop == "end" and t3.text == "just prose" and t3.tool_calls == []


def test_fake_model_script_and_exception():
    f = FakeModel([Turn("a", [], "end", {}), ModelError("down")])
    conv = f.start("s", [])
    assert conv.step(user_text="x").text == "a"
    with pytest.raises(ModelError):
        conv.step(tool_results=[ToolResult("1", "r")])
    assert f.calls[0]["user_text"] == "x" and f.calls[1]["tool_results"][0].call_id == "1"
    assert f.name == "fake"


def test_anthropic_missing_credentials_is_model_error(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    conv = AnthropicModel("m").start("s", [])
    with pytest.raises(ModelError, match="ANTHROPIC_API_KEY"):
        conv.step(user_text="go")


def test_openai_empty_reply_content_is_empty_string_and_error_prefix():
    stub = StubOpenAI([oai_resp(tool_calls=[oai_call("c1", "sql", "{}")], finish="tool_calls"),
                       oai_resp(content=None)])
    conv = OpenAICompatModel("m", "u", "k", client=stub).start("s", [SQL_SPEC])
    conv.step(user_text="go")
    conv.step(tool_results=[ToolResult("c1", "bad", is_error=True)])
    msgs = stub.requests[1]["messages"]
    assert msgs[3]["content"] == "ERROR: bad"
    assert conv.history[-1] == {"role": "assistant", "content": ""}


def test_anthropic_context_window_exceeded_maps_to_max_tokens():
    # M4: handled by the loop's continue / wrap-up path instead of raising.
    stub = StubAnthropic([canned("model_context_window_exceeded", text="partial")])
    t = AnthropicModel("m", client=stub).start("s", []).step(user_text="1")
    assert t.stop == "max_tokens" and t.text == "partial"


# ---------------- H1 task 2: caching, context editing, truncation ----------------

def test_request_has_cache_control_and_context_editing_and_betas():
    stub = StubAnthropic([canned(text="x")])
    AnthropicModel("m", client=stub).start("s", [SQL_SPEC]).step(user_text="go")
    req = stub.requests[0]
    assert req["cache_control"] == {"type": "ephemeral"}
    assert req["context_management"] == {"edits": [{
        "type": "clear_tool_uses_20250919",
        "trigger": {"type": "input_tokens", "value": 600000},
        "keep": {"type": "tool_uses", "value": 10},
        "clear_at_least": {"type": "input_tokens", "value": 100000}}]}
    assert req["betas"] == ["server-side-fallback-2026-07-01", "context-management-2025-06-27"]
    assert req["fallbacks"] == "default"


def test_requests_prefix_stable_across_turns():
    r1 = canned(stop_reason="tool_use", text="a", tool=("sql", {"query": "q"}))
    stub = StubAnthropic([r1, canned(text="b")])
    spec = ToolSpec("sql", "d", {"type": "object", "properties": {"z": {}, "a": {}}})
    conv = AnthropicModel("m", client=stub).start("sys", [spec])
    conv.step(user_text="go")
    conv.step(tool_results=[ToolResult("tu_1", "ok")])
    a, b = stub.requests
    for k in a:
        if k != "messages":
            assert json.dumps(a[k], sort_keys=False, default=str) == json.dumps(b[k], sort_keys=False, default=str), k
    assert b["messages"][:len(a["messages"])] == a["messages"]
    assert len(b["messages"]) == len(a["messages"]) + 2
    # tool schema serialised with sorted keys
    assert list(a["tools"][0]["input_schema"]["properties"]) == ["a", "z"]


def test_usage_cache_tokens_logged():
    resp = canned(text="x")
    resp.usage.cache_read_input_tokens = 40
    resp.usage.cache_creation_input_tokens = 9
    t = AnthropicModel("m", client=StubAnthropic([resp])).start("s", []).step(user_text="go")
    assert t.usage["cache_read_input_tokens"] == 40 and t.usage["cache_creation_input_tokens"] == 9


def test_max_tokens_tool_use_gets_not_executed_results_then_note():
    r1 = canned("max_tokens", text="cut", tool=("sql", {"query": "q"}))
    stub = StubAnthropic([r1, canned(text="ok")])
    conv = AnthropicModel("m", client=stub).start("s", [SQL_SPEC])
    t = conv.step(user_text="go")
    assert t.stop == "max_tokens" and t.tool_calls == []
    conv.step(user_text="shorter")
    last = stub.requests[1]["messages"][-1]
    assert last["role"] == "user"
    assert last["content"][0]["type"] == "tool_result" and last["content"][0]["tool_use_id"] == "tu_1"
    assert last["content"][0]["is_error"] is True
    assert last["content"][-1] == {"type": "text", "text": "shorter"}


@pytest.fixture
def no_key_env(monkeypatch):
    for v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_API_KEY"):
        monkeypatch.delenv(v, raising=False)


def test_anthropic_key_from_the_store_passed_explicitly(monkeypatch, no_key_env):
    import os
    from dfir.llm import keystore
    key = "k" * 40
    keystore.set("anthropic", key)
    seen = {}
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: seen.update(kw) or object())
    before = dict(os.environ)
    AnthropicModel("m").client
    assert seen["api_key"] == key and "auth_token" not in seen
    assert dict(os.environ) == before  # never exported into the environment


def test_anthropic_env_key_and_token_passed_explicitly(monkeypatch, no_key_env):
    seen = {}
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: seen.update(kw) or object())
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "t" * 40)
    AnthropicModel("m").client
    assert seen["auth_token"] == "t" * 40 and seen.get("api_key") is None
    seen.clear()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a" * 40)
    AnthropicModel("m").client
    assert seen["api_key"] == "a" * 40 and "auth_token" not in seen


def test_anthropic_model_repr_and_missing_message_hold_no_key(monkeypatch, no_key_env):
    from dfir.llm import keystore
    keystore.set("anthropic", "k" * 40)
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: object())
    m = AnthropicModel("m")
    m.client
    assert "k" * 40 not in repr(m) and "k" * 40 not in repr(vars(m))
    keystore.delete("anthropic")
    with pytest.raises(ModelError, match="dfir keys set"):
        AnthropicModel("m").client


def test_openai_compat_key_from_the_store_through_the_router(tmp_path, monkeypatch, no_key_env):
    import openai
    from dfir.llm import keystore
    from dfir.llm.router import Router
    monkeypatch.setenv("DFIR_ALT_BASE_URL", "http://localhost:1")
    keystore.set("openai_compat", "k" * 40)
    (tmp_path / "models.yaml").write_text(
        "roles:\n  lead:\n    - {provider: openai_compat, model: alt, base_url_env: DFIR_ALT_BASE_URL, "
        "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    seen = {}

    class Client:
        def __init__(self, **kw):
            seen.update(kw)
            self.chat = NS(completions=NS(create=lambda **k: oai_resp(content="hi")))
    monkeypatch.setattr(openai, "OpenAI", Client)
    conv = Router(tmp_path / "models.yaml").for_role("lead").start("s", [])
    assert conv.step(user_text="go").text == "hi"
    assert seen["api_key"] == "k" * 40 and seen["base_url"] == "http://localhost:1"


def test_openai_model_holds_key_privately():
    m = OpenAICompatModel("m", "u", "k" * 40)
    assert "k" * 40 not in repr(m) and not hasattr(m, "api_key")


def test_client_max_retries_from_constructor(monkeypatch):
    seen = {}
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: seen.update(kw) or object())
    AnthropicModel("m", max_retries=5).client
    assert seen["max_retries"] == 5


def test_seed_rebuilds_history_without_thinking():
    from dfir.llm.types import Exchange, ToolCall
    stub = StubAnthropic([canned(text="ok")])
    conv = AnthropicModel("m", client=stub).start("s", [SQL_SPEC])
    conv.seed([Exchange("go", None, Turn("hi", [ToolCall("tu_1", "sql", {"query": "q"})], "tool_use", {})),
               Exchange(None, [ToolResult("tu_1", "rows")], Turn("done", [], "end", {}))])
    conv.step(user_text="more")
    msgs = stub.requests[0]["messages"]
    assert [m["role"] for m in msgs] == ["user", "assistant", "user", "assistant", "user"]
    assert msgs[1]["content"] == [{"type": "text", "text": "hi"},
                                  {"type": "tool_use", "id": "tu_1", "name": "sql", "input": {"query": "q"}}]
    assert msgs[2]["content"][0]["type"] == "tool_result"


def test_openai_seed_and_max_tokens_orphans():
    from dfir.llm.types import Exchange, ToolCall
    stub = StubOpenAI([oai_resp("ok")])
    conv = OpenAICompatModel("m", "u", "k", client=stub).start("s", [SQL_SPEC])
    conv.seed([Exchange("go", None, Turn("hi", [ToolCall("c1", "sql", {"query": "q"})], "tool_use", {}))])
    conv.step(user_text="next")
    msgs = stub.requests[0]["messages"]
    assert msgs[2]["tool_calls"][0]["id"] == "c1"
    assert msgs[3]["role"] == "tool" and msgs[3]["tool_call_id"] == "c1"
    assert msgs[4] == {"role": "user", "content": "next"}


def test_seed_never_emits_empty_text_block():
    from dfir.llm.types import Exchange
    stub = StubAnthropic([canned(text="ok")])
    conv = AnthropicModel("m", client=stub).start("s", [])
    conv.seed([Exchange("go", None, Turn("", [], "end", {}))])
    conv.step(user_text="more")
    for m in stub.requests[0]["messages"]:
        for b in m["content"]:
            assert not (b["type"] == "text" and not b["text"])


def test_seed_keeps_thinking_for_same_model_only():
    r1 = canned(stop_reason="tool_use", text="a", tool=("sql", {"query": "q"}))
    src = AnthropicModel("m1", client=StubAnthropic([r1])).start("s", [SQL_SPEC])
    turn = src.step(user_text="go")
    from dfir.llm.types import Exchange
    ex = [Exchange("go", None, turn)]
    same = StubAnthropic([canned(text="x")])
    c = AnthropicModel("m1", client=same).start("s", [SQL_SPEC])
    c.seed(ex)
    c.step(tool_results=[ToolResult("tu_1", "r")])
    assert same.requests[0]["messages"][1]["content"] is r1.content
    other = StubAnthropic([canned(text="x")])
    c2 = AnthropicModel("m2", client=other).start("s", [SQL_SPEC])
    c2.seed(ex)
    c2.step(tool_results=[ToolResult("tu_1", "r")])
    assert all(b["type"] != "thinking" for b in other.requests[0]["messages"][1]["content"])


def test_context_editing_values_are_configurable():
    stub = StubAnthropic([canned(text="x")])
    AnthropicModel("m", client=stub, context_trigger_tokens=300000, context_keep_tool_uses=4,
                   context_clear_at_least_tokens=50000).start("s", []).step(user_text="go")
    edit = stub.requests[0]["context_management"]["edits"][0]
    assert edit["trigger"]["value"] == 300000 and edit["keep"]["value"] == 4
    assert edit["clear_at_least"]["value"] == 50000


def test_settings_reach_anthropic_model_through_router(tmp_path):
    from dfir.llm.router import DEFAULT_FACTORIES, Router
    from dfir.settings import Settings
    y = tmp_path / "models.yaml"
    y.write_text("roles: {lead: [{provider: anthropic, model: m}]}", encoding="utf-8")
    st = Settings(workers=1, tools={}, llm_context_trigger_tokens=111000, llm_context_keep_tool_uses=3,
                  llm_context_clear_at_least_tokens=22000)
    stub = StubAnthropic([canned(text="x")])
    real = DEFAULT_FACTORIES["anthropic"]
    facts = {"anthropic": lambda cfg: _with_client(real(cfg), stub)}
    r = Router(y, factories=facts, max_retries=st.llm_max_retries, model_defaults=st.llm_model_defaults())
    r.for_role("lead").start("s", []).step(user_text="go")
    edit = stub.requests[0]["context_management"]["edits"][0]
    assert (edit["trigger"]["value"], edit["keep"]["value"], edit["clear_at_least"]["value"]) == (111000, 3, 22000)


def _with_client(model, client):
    model._client = client
    return model


def _fallback_run(second_model_id):
    """Primary anthropic model m1 fails on turn 3; fallback anthropic model takes over via seed()."""
    from dfir.llm.router import Router
    import tempfile, pathlib
    req = httpx.Request("POST", "http://x")
    r1 = canned(stop_reason="tool_use", text="a", tool=("sql", {"query": "q"}))
    r2 = canned(text=None)  # thinking only: neutral turn text is empty
    primary = StubAnthropic([r1, r2, anthropic.APIConnectionError(request=req)])
    second = StubAnthropic([canned(text="recovered")])
    y = pathlib.Path(tempfile.mkdtemp()) / "models.yaml"
    y.write_text("roles: {lead: [{provider: p, model: m1}, {provider: s, model: %s}]}" % second_model_id,
                 encoding="utf-8")
    facts = {"p": lambda cfg: AnthropicModel(cfg["model"], client=primary),
             "s": lambda cfg: AnthropicModel(cfg["model"], client=second)}
    conv = Router(y, factories=facts).for_role("lead").start("s", [SQL_SPEC])
    conv.step(user_text="go")
    conv.step(tool_results=[ToolResult("tu_1", "rows")])
    t = conv.step(user_text="again")
    assert t.text == "recovered"
    return conv, second.requests[0]["messages"], r1, r2


def _assert_no_empty_text(msgs):
    for m in msgs:
        if isinstance(m["content"], list):
            for b in m["content"]:
                d = b if isinstance(b, dict) else vars(b)
                assert not (d["type"] == "text" and not d["text"])


def test_fallback_to_different_model_replays_neutral_without_thinking():
    conv, msgs, _, _ = _fallback_run("m2")
    _assert_no_empty_text(msgs)
    assistants = [m for m in msgs if m["role"] == "assistant"]
    assert len(assistants) == 2
    assert all(b["type"] != "thinking" for m in assistants for b in m["content"])
    assert assistants[1]["content"] == [{"type": "text", "text": "(no output)"}]
    assert msgs[-1]["role"] == "user" and msgs[-1]["content"][0]["text"] == "again"
    assert "thinking blocks dropped" in " ".join(conv.drain_notes())


def test_fallback_to_same_model_id_keeps_thinking_blocks():
    conv, msgs, r1, r2 = _fallback_run("m1")
    _assert_no_empty_text(msgs)
    assistants = [m for m in msgs if m["role"] == "assistant"]
    assert assistants[0]["content"] is r1.content and assistants[1]["content"] is r2.content
    assert "thinking blocks preserved" in " ".join(conv.drain_notes())
