from dfir.team.parse import parse_json_object


def test_parse_last_object():
    text = 'first {"a": 1} then {"b": 2, "c": {"d": 3}} done'
    assert parse_json_object(text) == {"b": 2, "c": {"d": 3}}


def test_parse_fenced_json():
    text = 'Verdict:\n```json\n{"decision": "accept", "reason": "ok"}\n```\n'
    assert parse_json_object(text, ("decision",)) == {"decision": "accept", "reason": "ok"}


def test_parse_required_keys():
    text = '{"decision": "accept"} {"other": 1}'
    assert parse_json_object(text, ("decision",)) == {"decision": "accept"}
    assert parse_json_object('{"reason": "x"}', ("decision",)) is None


def test_parse_garbage_returns_none():
    for t in ("", "{", "no json", "[1,2]"):
        assert parse_json_object(t) is None
    assert parse_json_object(None) is None  # type: ignore[arg-type]
