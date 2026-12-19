"""The alert record preparation (socaas_alerts.py) and the get_alert_records operation.

Pure checks run the mapping and the description card directly. The operation checks drive
get_alert_records over the loopback SOCaaS fake, including the pacing and the rate-limit stop.
Sample values only (documentation addresses, invented names).
"""
import html.parser
import importlib

import pytest

from typed import validate
from conftest import call

pure = importlib.import_module("socaas.socaas_alerts")
ops = importlib.import_module("socaas.operations")

LOGGING_RECOMMENDATION = (
    "The logging status for the device mentioned below is down: \r\n\r\n\r\n "
    "Device Name FGT_Sample IP Address 198.51.100.10 Device Platform FortiGate-VM64 "
    "Serial Number FGVMSAMPLE000001 Please, identify the affected device(s). "
    "Resolve the issue to resume monitoring.. "
)


def _raw(**over):
    record = {
        "uuid": "00000000-0000-4000-8000-0000000000b1",
        "id": 390685,
        "name": "Device(s) stopped sending logs to SOCaaS",
        "severity": "High",
        "type": "Logging",
        "status": "Closed (Resolved)",
        "sla": "Met",
        "description": "Fortinet SOC has detected Device Logging Issue for FGT_Sample",
        "closure_notes": "resolved",
        "analysis_recommendation": LOGGING_RECOMMENDATION,
        "escalation_path": "CSE_Sample_Escalation Path",
        "affected_endpoint": "FGVMSAMPLE000001",
        "client_uuid": "00000000-0000-4000-8000-0000000000aa",
        "client_name": "Sample Client",
        "fc_account_id": 100001,
        "fc_client_name": "",
        "created_date": "2026-01-01T00:00:00Z",
        "modified_date": "2026-01-02T03:04:05.123456Z",
        "self_fc_account_id": 100001,
        "mssp_fc_account_id": 100001,
    }
    record.update(over)
    return record


class _Text(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def _visible(markup):
    parser = _Text()
    parser.feed(markup)
    import html as _h
    return " ".join(_h.unescape("".join(parser.parts)).split())


# -- mapping -----------------------------------------------------------------------

def test_status_closed_and_reason():
    assert pure.alert_status("Closed (Resolved)") == "Closed"
    assert pure.closure_reason("Closed (Resolved)") == "Resolved"
    assert pure.closure_reason("Closed (False Positive)") == "False Positive"
    assert pure.closure_reason("closed(duplicate)") == "Duplicate"
    # no exact Closure Reason item: blank, the closure notes carry it
    assert pure.alert_status("Closed (No Activity)") == "Closed"
    assert pure.closure_reason("Closed (No Activity)") == ""
    assert pure.closure_reason("Closed (Risk Accepted)") == ""
    assert pure.alert_status("Escalated") == "Open"
    assert pure.closure_reason("Escalated") == ""


def test_type_maps_to_tenant_picklist_and_falls_back():
    assert pure.alert_type("Logging") == "Logging"
    assert pure.alert_type("Brute Force") == "Brute Force"
    assert pure.alert_type("Intrusion detection") == "Intrusion"
    assert pure.alert_type("Something new") == "Other / Unknown"
    assert set(pure.ALERT_TYPE_MAP.values()) <= set(pure.ALERT_TYPE_VALUES)


def test_sla_and_epoch():
    assert pure.sla_status("Met") == "Met"
    assert pure.sla_status("Missed") == "Missed"
    assert pure.sla_status("") == "NA"
    assert pure.epoch("2026-01-01T00:00:00Z") == 1767225600
    assert pure.epoch("2026-01-02T03:04:05.123456Z") == 1767323045
    assert pure.epoch("not a date") is None
    assert pure.epoch("") is None


def test_device_block_is_parsed_and_removed_from_the_recommendation():
    device, reco = pure.parse_device(LOGGING_RECOMMENDATION)
    assert device == {"name": "FGT_Sample", "ip": "198.51.100.10",
                      "platform": "FortiGate-VM64", "serial": "FGVMSAMPLE000001"}
    assert reco == "Please, identify the affected device(s). Resolve the issue to resume monitoring."
    assert "Device Name" not in reco


def test_no_device_block_keeps_the_text():
    device, reco = pure.parse_device("Review the endpoint and contain it.")
    assert device == {}
    assert reco == "Review the endpoint and contain it."


def test_logging_alert_fields_come_from_the_device_block():
    item = pure.prepare_alert(_raw())
    assert item["hostName"] == "FGT_Sample"
    assert item["hostIP"] == "198.51.100.10"
    assert item["reportingDeviceName"] == "FGT_Sample"
    assert item["reportingDeviceIP"] == "198.51.100.10"
    assert item["deviceSerialNo"] == "FGVMSAMPLE000001"
    assert item["monitoredDeviceType"] == "FortiGate-VM64"
    assert item["sourceTool"] == "FortiGuard SOCaaS"
    assert item["ticketID"] == "390685"
    assert item["category"] == "Logging"
    assert item["subSource"] == "Sample Client"
    assert item["escalationReason"] == "CSE_Sample_Escalation Path"
    assert item["alert_status"] == "Closed"
    assert item["alert_closure_reason"] == "Resolved"
    assert item["alert_type"] == "Logging"
    assert item["alert_sla"] == "Met"
    assert item["resolveddate"] == pure.epoch("2026-01-02T03:04:05.123456Z")
    assert item["alertDetectionDate"] == pure.epoch("2026-01-01T00:00:00Z")
    assert item["firstSeen"] == ""
    assert item["socaas_enriched"] is False
    # every raw key stays, so the sourcedata snapshot is the whole SOCaaS record
    assert item["uuid"] == "00000000-0000-4000-8000-0000000000b1"
    assert item["socaas_description"].startswith("Fortinet SOC has detected")


def test_endpoint_alert_uses_the_affected_endpoint():
    item = pure.prepare_alert(_raw(type="Malware", status="Escalated", closure_notes="",
                                   analysis_recommendation="Isolate the host.",
                                   affected_endpoint="host-a.sample.invalid", sla="Missed"))
    assert item["hostName"] == "host-a.sample.invalid"
    assert item["hostIP"] == ""
    assert item["alert_status"] == "Open"
    assert item["alert_closure_reason"] == ""
    assert item["resolveddate"] == ""
    assert item["alert_type"] == "Malware"
    assert item["alert_sla"] == "Missed"


def test_ip_endpoint_goes_to_host_ip():
    item = pure.prepare_alert(_raw(affected_endpoint="198.51.100.77", analysis_recommendation=""))
    assert item["hostIP"] == "198.51.100.77"
    assert item["hostName"] == ""


def test_enriched_record_carries_the_portal_side():
    detail = {"detected_date": "2026-01-01T00:00:00Z", "escalation_date": "2026-01-01T00:05:00Z",
              "events": [{"uuid": "e1"}], "indicators": [{"value": "198.51.100.9", "type": "ip"}],
              "assets": [], "endpoints": [], "attachments": [
                  {"portal_uuid": "a1", "file": {"filename": "evidence.zip"}}],
              "forensic_analysis": []}
    comments = [{"content": "older", "create_user": "a", "created_date": "2026-01-03T00:00:00Z"},
                {"content": "newer", "create_user": "b", "created_date": "2026-01-04T00:00:00Z"}]
    item = pure.prepare_alert(_raw(), detail, comments)
    assert item["socaas_enriched"] is True
    assert item["firstSeen"] == pure.epoch("2026-01-01T00:00:00Z")
    assert item["attachmentNames"] == "evidence.zip"
    assert item["socaas_last_comment_date"] == "2026-01-04T00:00:00Z"
    assert item["socaas_indicators"] == [{"value": "198.51.100.9", "type": "ip"}]
    assert "1 event(s), 1 indicator(s)" in item["description"]
    assert "198.51.100.9 (ip)" in item["description"]


# -- the card ----------------------------------------------------------------------

def test_card_puts_summary_and_recommendation_inside_the_clip():
    item = pure.prepare_alert(_raw(
        description="<p>" + "A long SOC description sentence. " * 20 + "</p>",
        analysis_recommendation="Identify the affected device(s). " * 12))
    text = _visible(item["description"])
    assert text.index("Summary") < text.index("Recommendation")
    clip = text[:400]
    assert "Recommendation" in clip
    assert "Identify the affected device(s)" in clip
    assert "Details" in text[400:] or "Details" in text


def test_card_escapes_every_value():
    item = pure.prepare_alert(_raw(name="<img src=x onerror=alert(1)>",
                                   description="<script>bad()</script> plain"))
    assert "<script" not in item["description"]
    assert "<img" not in item["description"]
    assert "&lt;img" in item["description"]


def test_card_lists_indicators_with_a_cap():
    detail = {"indicators": [{"value": "198.51.100.%d" % n, "type": "ip"} for n in range(30)]}
    item = pure.prepare_alert(_raw(), detail, [])
    assert "Indicators (30)" in item["description"]
    assert "+5 more in the SOCaaS portal" in item["description"]


# -- pacing ------------------------------------------------------------------------

def test_pacer_spaces_calls_by_the_interval():
    now = [0.0]
    sleeps = []

    def clock():
        return now[0]

    def sleep(seconds):
        sleeps.append(round(seconds, 3))
        now[0] += seconds

    pacer = pure.GetPacer(60, clock=clock, sleep=sleep)  # one call a second
    for _ in range(4):
        pacer.wait()
        now[0] += 0.25  # the call itself takes a quarter second
    assert sleeps == [0.75, 0.75, 0.75]


# -- the operation -----------------------------------------------------------------

@pytest.fixture
def no_pacing(monkeypatch):
    """Keep the op's pacer from sleeping in tests; the pacing itself is covered above."""
    class _Instant(pure.GetPacer):
        def __init__(self, per_minute, **_):
            super().__init__(per_minute, sleep=lambda seconds: None)
    monkeypatch.setattr(ops, "GetPacer", _Instant)


def test_get_alert_records_prepares_every_alert_and_enriches(fake, config, ops, no_pacing):
    out = call(ops, config, "get_alert_records", {"enrich_limit": 150})
    assert out["count"] == len(out["alerts"]) >= 1
    assert out["enriched"] == out["count"]
    assert out["degraded"] == 0 and out["rate_limited"] is False
    first = out["alerts"][0]
    assert first["alert_status"] in ("Open", "Closed")
    assert first["socaas_enriched"] is True
    assert "<div" in first["description"]
    validate("get_alert_records", out)


def test_get_alert_records_list_values_only_with_zero_limit(fake, config, ops):
    out = call(ops, config, "get_alert_records", {"enrich_limit": 0})
    assert out["count"] >= 1
    assert out["enriched"] == 0
    assert all(alert["socaas_enriched"] is False for alert in out["alerts"])
    assert all("not read in this run" in alert["description"] for alert in out["alerts"])


def test_get_alert_records_stops_enriching_on_the_rate_limit(ops, config, no_pacing):
    from fake_socaas import FakeSOCAAS
    # one GET for the window, then the rate limit answers every detail read
    with FakeSOCAAS(rate_limit_gets=1) as limited:
        cfg = dict(config, server=limited.base, accessToken=limited.token,
                   refreshToken=limited.refresh_token)
        out = call(ops, cfg, "get_alert_records", {"enrich_limit": 150})
    assert out["count"] >= 1
    assert out["rate_limited"] is True
    assert out["enriched"] == 0
    assert out["degraded"] == 1, "the rate limit stops the enrichment, it does not fail the window"
    assert all(alert["socaas_enriched"] is False for alert in out["alerts"])


# -- get_sync_data: many alerts in one call ----------------------------------------

def test_get_sync_data_reads_detail_and_thread_for_every_alert(fake, config, ops, no_pacing):
    alerts = call(ops, config, "get_alert_list", {})
    uuids = [a["uuid"] for a in alerts][:3]
    out = call(ops, config, "get_sync_data", {"alert_uuids": ",".join(uuids)})
    assert out["requested"] == len(uuids) and out["thread_read"] == uuids
    assert out["failed_threads"] == [] and out["not_read"] == [] and out["rate_limited"] is False
    assert {d["uuid"] for d in out["details"]} == set(uuids)
    assert all(c["alert_uuid"] in uuids for c in out["threads"])


def test_get_sync_data_records_a_missing_alert_without_failing(fake, config, ops, no_pacing):
    real = call(ops, config, "get_alert_list", {})[0]["uuid"]
    ghost = "00000000-0000-4000-8000-00000000dead"
    out = call(ops, config, "get_sync_data", {"alert_uuids": [real, ghost]})
    assert real in out["thread_read"] and real in {d["uuid"] for d in out["details"]}
    assert ghost in out["failed_details"]
    assert ghost not in {d["uuid"] for d in out["details"]}


def test_get_sync_data_stops_at_the_time_budget(fake, config, ops, no_pacing):
    uuids = [a["uuid"] for a in call(ops, config, "get_alert_list", {})][:3]
    out = call(ops, config, "get_sync_data", {"alert_uuids": uuids, "time_budget": -1})
    assert out["not_read"] == uuids and out["thread_read"] == [] and out["threads"] == []
