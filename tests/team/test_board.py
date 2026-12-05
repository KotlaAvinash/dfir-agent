import pytest

from dfir.team.board import BoardError, TaskBoard
from dfir.team.records import TeamRecords


@pytest.fixture
def board(tmp_path):
    return TaskBoard(TeamRecords(tmp_path))


def _mk(b, by="lead-1", title="t"):
    return b.create("analysis", title, "detail", "specialist-eventlogs", by)


def test_lead_creates_open_task(board):
    t = _mk(board)
    assert t.status == "open" and t.id == "T1" and board.get("T1") is t or board.get("T1").status == "open"
    assert _mk(board, by="orchestrator").status == "open"
    assert board.records.tasks()[0].id == "T1"


def test_specialist_cannot_create(board):
    with pytest.raises(BoardError):
        _mk(board, by="specialist-eventlogs-1")


def test_propose_then_accept_by_lead(board):
    t = board.propose("analysis", "t", "d", "specialist-eventlogs", "specialist-eventlogs-1")
    assert t.status == "proposed"
    assert board.accept(t.id, "lead-1").status == "open"
    assert board.start(t.id).status == "working"
    assert board.complete(t.id, "res").result == "res"
    assert board.get(t.id).status == "done"


def test_non_lead_cannot_accept(board):
    t = board.propose("analysis", "t", "d", "r", "specialist-eventlogs-1")
    with pytest.raises(BoardError):
        board.accept(t.id, "specialist-eventlogs-1")
    with pytest.raises(BoardError):
        board.decline(t.id, "critic-1", "no")
    assert board.get(t.id).status == "proposed"


def test_decline_records_reason(board):
    t = board.propose("analysis", "t", "d", "r", "specialist-eventlogs-1")
    d = board.decline(t.id, "orchestrator", "out of scope")
    assert d.status == "declined" and d.reason == "out of scope"


def test_invalid_transition_raises(board):
    t = board.propose("analysis", "t", "d", "r", "specialist-eventlogs-1")
    with pytest.raises(BoardError):
        board.complete(t.id, "x")
    open_t = _mk(board)
    with pytest.raises(BoardError):
        board.accept(open_t.id, "lead-1")
    with pytest.raises(BoardError):
        board.get("T99")


def test_block_records_reason(board):
    t = _mk(board)
    board.start(t.id)
    b = board.block(t.id, "needs data")
    assert b.status == "blocked" and b.reason == "needs data"
    assert [x.id for x in board.list(status="blocked")] == [t.id]
    assert board.list(role="nobody") == []


def test_render_escapes_pipes(board):
    _mk(board, title="a|b\nc")
    out = board.render()
    assert "a\\|b c" in out and out.splitlines()[0].startswith("| id")
    assert board.render(status="done").count("\n") == 1
