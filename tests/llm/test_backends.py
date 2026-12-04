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
    assert t.tool_calls[0].id == "tu_1" and t.usage == {"input_tokens": 5, "output_tokens": 7}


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
    assert t.usage == {"input_tokens": 4, "output_tokens": 6}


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
