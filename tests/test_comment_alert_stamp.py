"""get_comment_list stamps the alert on every comment (Sync matches by it)."""
from conftest import call

ALERT = "3a90b295-c110-4333-a361-469789cb5b16"


def test_every_comment_carries_its_alert_uuid(ops, monkeypatch):
    envelope = {"result": {"status": 0, "errorArr": [], "data": [
        {"content": "one", "tag": ""}, {"content": "two", "tag": ""}]}}
    monkeypatch.setattr(ops, "make_api_call", lambda *a, **k: envelope)
    out = call(ops, {}, "get_comment_list", {"module": "alerts", "uuid": ALERT})
    assert [c["alert_uuid"] for c in out] == [ALERT, ALERT]


def test_an_empty_thread_stays_empty(ops, monkeypatch):
    monkeypatch.setattr(ops, "make_api_call",
                        lambda *a, **k: {"result": {"status": 0, "errorArr": [], "data": []}})
    assert call(ops, {}, "get_comment_list", {"module": "alerts", "uuid": ALERT}) == []
