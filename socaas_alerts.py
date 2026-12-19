"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end

Turn a SOCaaS alert into FortiSOAR-ready alert fields.

Pure functions only (no platform imports), so the offline tests and the ingestion spec's sample
record run them directly. ``operations.get_alert_records`` calls :func:`prepare_alert` for every
alert in the window. The keys it returns are named after the FortiSOAR alert fields they feed
(``hostName``, ``closureReason`` ...), except the picklist values, which carry an ``alert_`` prefix.
The ingestion Create Record is a plain 1:1 map of those keys (ingestion_spec.py), so all the
SOCaaS interpretation lives here.

The description is an HTML card in the NDR style: the triage summary and the SOC's recommendation
come first and fit FortiSOC's ~400-character visible clip; the device, the correlations and the
portal thread follow.
"""

import html
import ipaddress
import re
import time
from datetime import datetime, timezone

# -- picklist mappings ----------------------------------------------------------

# SOCaaS alert type (lower-cased) -> the tenant's AlertType picklist item. Only values the picklist
# really holds; anything else lands on the picklist default, and the raw SOCaaS text is kept in
# ``category`` so nothing is lost.
ALERT_TYPE_MAP = {
    "logging": "Logging",
    "intrusion": "Intrusion",
    "intrusion detection": "Intrusion",
    "malware": "Malware",
    "vulnerability": "Vulnerability",
    "brute force": "Brute Force",
    "brute force attempts": "Brute Force Attempts",
    "policy violation": "Policy Violation",
    "phishing": "Phishing",
    "ransomware": "Ransomware",
    "data exfiltration": "Data Exfiltration",
    "denial of service": "Denial of Service",
    "botnet": "Botnet",
    "command and control": "Command and Control",
    "lateral movement": "Lateral Movement",
    "reconnaissance": "Reconnaissance",
    "unauthorized access": "Unauthorized Access",
    "privilege escalation": "Privilege Escalation",
    "persistence": "Persistence",
    "connectivity": "Connectivity",
    "availability": "Availability",
    "performance": "Performance",
    "configuration": "Configuration",
    "compliance": "Compliance",
}
DEFAULT_ALERT_TYPE = "Other / Unknown"
ALERT_TYPE_VALUES = sorted(set(ALERT_TYPE_MAP.values()) | {DEFAULT_ALERT_TYPE})

# SOCaaS 'sla' -> SLAState picklist. Anything else is NA.
SLA_MAP = {"met": "Met", "missed": "Missed"}
SLA_DEFAULT = "NA"

SEVERITY_COLORS = {
    "critical": "#d9363e",
    "high": "#f0762a",
    "medium": "#e3a008",
    "low": "#2f9e6f",
}

# SOCaaS escalates an alert to the analyst as a closed status once the SOC closes it: "Closed
# (Resolved)", "Closed (No Activity)", "Closed (Risk Accepted)", "Closed (False Positive)" ...
# Anything else (Escalated, Confirmed, In Progress) is still open on the portal.
CLOSED_MARKERS = ("closed",)

# Display budgets, in visible characters (FortiSOC clips a description at about 400 visible
# characters behind "View More"; tags do not count). Title + pills + summary + recommendation fit
# inside that budget, so the clip falls inside the recommendation or just after it.
TITLE_LIMIT = 90
SUMMARY_LIMIT = 110
RECOMMENDATION_LIMIT = 130
COMMENT_LIMIT = 300
INDICATOR_LIMIT = 25
COMMENTS_SHOWN = 5

FSR_SOURCE_TOOL = "FortiGuard SOCaaS"

# Device block the SOC writes into the recommendation of a logging alert:
#   "... Device Name <name> IP Address <ip> Device Platform <platform> Serial Number <serial> ..."
DEVICE_RE = re.compile(
    r"Device Name\s+(?P<name>.+?)\s+IP Address\s+(?P<ip>\S+)\s+Device Platform\s+(?P<platform>.+?)"
    r"\s+Serial Number\s+(?P<serial>\S+)",
    re.S,
)


# -- small helpers ---------------------------------------------------------------

def clean_text(value):
    """HTML or plain SOCaaS text -> single-spaced visible text."""
    if value is None:
        return ""
    text = re.sub(r"<[^>]+>", " ", str(value))
    text = html.unescape(text)
    return " ".join(text.split())


def trim_text(text, limit):
    """Cut at a word boundary and say so. Never cuts mid-word."""
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = cut.rfind(" ")
    if end > limit * 0.6:
        cut = cut[:end]
    return cut.rstrip(" .,;:") + " …"


def epoch(iso):
    """RFC3339 (with Z or fractions) -> epoch seconds, or None when absent or malformed."""
    if not iso:
        return None
    try:
        text = str(iso).replace("Z", "+00:00")
        if "+" not in text[10:] and "-" not in text[10:]:
            text += "+00:00"
        parsed = datetime.fromisoformat(text)
        return int(parsed.astimezone(timezone.utc).timestamp())
    except ValueError:
        return None


def _epoch_or_blank(iso):
    value = epoch(iso)
    return "" if value is None else value


def _utc_text(iso):
    """2026-04-27T21:59:04Z -> 2026-04-27 21:59:04 (UTC); anything else shown as given."""
    match = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", str(iso or ""))
    return "{0} {1}".format(match.group(1), match.group(2)) if match else str(iso or "unknown")


def is_ip(value):
    try:
        ipaddress.ip_address(str(value or "").strip())
        return True
    except ValueError:
        return False


# -- the mapping -----------------------------------------------------------------

def is_closed(status):
    value = str(status or "").strip().lower()
    return value == "false positive" or any(value.startswith(marker) for marker in CLOSED_MARKERS)


def alert_status(status):
    """SOCaaS status -> the FortiSOAR AlertStatus item (Open or Closed)."""
    return "Closed" if is_closed(status) else "Open"


def closure_reason(status):
    """SOCaaS closed status -> the Closure Reason item. Only the closures with an exact match get one.

    "Closed (No Activity)" and "Closed (Risk Accepted)" have no Closure Reason item that means the
    same, so they stay blank and the SOC's own closure notes carry the explanation.
    """
    if not is_closed(status):
        return ""
    value = str(status or "").lower()
    if "resolved" in value:
        return "Resolved"
    if "false positive" in value or "falsepositive" in value:
        return "False Positive"
    if "duplicate" in value:
        return "Duplicate"
    return ""


def alert_type(raw_type):
    return ALERT_TYPE_MAP.get(str(raw_type or "").strip().lower(), DEFAULT_ALERT_TYPE)


def sla_status(raw_sla):
    return SLA_MAP.get(str(raw_sla or "").strip().lower(), SLA_DEFAULT)


def parse_device(recommendation):
    """Split the device block out of a logging alert's recommendation.

    Returns (device, recommendation_without_block). ``device`` is {} for alerts without the block.
    """
    text = clean_text(recommendation)
    match = DEVICE_RE.search(text)
    if not match:
        return {}, text
    device = {
        "name": clean_text(match.group("name")),
        "ip": clean_text(match.group("ip")),
        "platform": clean_text(match.group("platform")),
        "serial": clean_text(match.group("serial")),
    }
    # The recommendation is what the SOC asks for, so it is the text after the block; the lead-in
    # before it ("the logging status ... is down") only stands in when nothing follows.
    rest = text[match.end():].strip(" .")
    if not rest:
        rest = text[:match.start()].strip(" .")
    rest = re.sub(r"\.\s*\.", ".", rest)
    return device, (rest + ".") if rest else ""


def _endpoint_fields(affected, device):
    """The host and device fields. A parsed device wins; otherwise the affected endpoint is an IP or a name."""
    fields = {"hostName": "", "hostIP": "", "deviceSerialNo": "", "reportingDeviceName": "",
              "reportingDeviceIP": "", "monitoredDeviceType": ""}
    if device:
        fields["hostName"] = device["name"]
        fields["hostIP"] = device["ip"] if is_ip(device["ip"]) else ""
        fields["reportingDeviceName"] = device["name"]
        fields["reportingDeviceIP"] = device["ip"] if is_ip(device["ip"]) else ""
        fields["deviceSerialNo"] = device["serial"]
        fields["monitoredDeviceType"] = device["platform"]
        return fields
    affected = clean_text(affected)
    if affected:
        if is_ip(affected):
            fields["hostIP"] = affected
        else:
            fields["hostName"] = affected
    return fields


# -- the description card --------------------------------------------------------

def _e(value):
    return html.escape("" if value is None else str(value), quote=True)


def _pill(text, color="", solid=False):
    if solid:
        style = "background:{0};color:#fff;border:1px solid {0}".format(color)
    else:
        style = "background:rgba(128,140,160,.16);border:1px solid rgba(128,140,160,.35)"
    return ('<span style="display:inline-block;padding:2px 10px;margin:0 6px 4px 0;border-radius:999px;'
            'font-size:12px;font-weight:600;{0}">{1}</span>'.format(style, _e(text)))


def _section(title, body):
    return ('<div style="margin-top:10px"><div style="margin:0 0 4px 0;font-size:11px;font-weight:700;'
            'letter-spacing:.08em;text-transform:uppercase;opacity:.7">{0}</div>{1}</div>'
            .format(_e(title), body))


def render_card(card):
    """The alert description: title, pills, summary, recommendation, then the details.

    ``card`` keys: title, severity, status, type, summary, recommendation, rows ([(label, text)]),
    indicators ([str]), comments ([(meta, text)]). Every value is escaped here.
    """
    severity = card.get("severity") or "Medium"
    color = SEVERITY_COLORS.get(severity.lower(), SEVERITY_COLORS["medium"])
    pills = _pill(severity, color, solid=True) + _pill(card.get("status") or "")
    if card.get("type"):
        pills += _pill(card["type"])
    summary = trim_text(card.get("summary"), SUMMARY_LIMIT) or "No SOCaaS description."
    recommendation = trim_text(card.get("recommendation"), RECOMMENDATION_LIMIT) or \
        "No recommendation from the Fortinet SOC."

    parts = [
        '<div style="font-family:inherit;font-size:14px;line-height:1.4;border-left:4px solid {0};'
        'padding:4px 0 4px 14px">'.format(color),
        '<div style="font-size:16px;font-weight:700">{0}</div>'.format(
            _e(trim_text(card.get("title"), TITLE_LIMIT) or "SOCaaS alert")),
        '<div style="margin-top:6px">{0}</div>'.format(pills),
        _section("Summary", '<div style="font-size:13px">{0}</div>'.format(_e(summary))),
        _section("Recommendation", '<div style="font-size:13px">{0}</div>'.format(_e(recommendation))),
    ]

    rows = "".join(
        '<tr><td style="border:0;padding:4px 14px 4px 0;white-space:nowrap;vertical-align:top;opacity:.7">'
        '{0}</td><td style="border:0;padding:4px 0;vertical-align:top;word-break:break-word">{1}</td></tr>'
        .format(_e(label), _e(text))
        for label, text in card.get("rows") or [])
    parts.append(_section("Details", '<table style="border:0;border-collapse:collapse;font-size:13px">'
                                     '{0}</table>'.format(rows)))

    indicators = card.get("indicators") or []
    if indicators:
        shown = indicators[:INDICATOR_LIMIT]
        more = len(indicators) - len(shown)
        body = "<br>".join(_e(value) for value in shown)
        if more > 0:
            body += "<br>+{0} more in the SOCaaS portal".format(more)
        parts.append(_section("Indicators ({0})".format(len(indicators)),
                              '<div style="font-family:SFMono-Regular,Menlo,Consolas,monospace;'
                              'font-size:12px">{0}</div>'.format(body)))

    comments = card.get("comments") or []
    if comments:
        lines = "".join('<div style="margin:0 0 6px 0"><b>{0}</b><br>{1}</div>'.format(_e(meta), _e(text))
                        for meta, text in comments[:COMMENTS_SHOWN])
        more = len(comments) - COMMENTS_SHOWN
        if more > 0:
            lines += "<div>{0} earlier comment(s) in the SOCaaS portal</div>".format(more)
        parts.append(_section("SOCaaS comments ({0})".format(len(comments)),
                              '<div style="font-size:13px">{0}</div>'.format(lines)))

    parts.append("</div>")
    return "".join(parts)


def _details_rows(raw, detail, enriched, device, affected):
    rows = []
    if device:
        rows.append(("Device", "{0} | {1} | {2} | serial {3}".format(
            device["name"], device["ip"] or "no IP", device["platform"], device["serial"])))
    elif affected:
        rows.append(("Endpoint", clean_text(affected)))
    if raw.get("client_name"):
        rows.append(("Client", clean_text(raw["client_name"])))
    if raw.get("escalation_path"):
        rows.append(("Escalation path", clean_text(raw["escalation_path"])))
    rows.append(("SLA", clean_text(raw.get("sla")) or "unknown"))
    rows.append(("Created (UTC)", _utc_text(raw.get("created_date"))))
    if enriched:
        rows.append(("Detected (UTC)", _utc_text(detail.get("detected_date")) if detail.get("detected_date")
                     else "unknown"))
        rows.append(("Escalated (UTC)", _utc_text(detail.get("escalation_date")) if detail.get("escalation_date")
                     else "unknown"))
        rows.append(("Correlated", "{0} event(s), {1} indicator(s), {2} asset(s), {3} endpoint(s), "
                                   "{4} attachment(s)".format(
                                       len(detail.get("events") or []), len(detail.get("indicators") or []),
                                       len(detail.get("assets") or []), len(detail.get("endpoints") or []),
                                       len(detail.get("attachments") or []))))
    else:
        rows.append(("Portal detail", "not read in this run (the list values are shown)"))
    notes = clean_text(raw.get("closure_notes"))
    if is_closed(raw.get("status")) and notes and notes.lower() != "na":
        rows.append(("Closure notes", notes))
    if raw.get("id") is not None:
        rows.append(("SOCaaS alert", "#{0}".format(raw.get("id"))))
    return rows


def prepare_alert(raw, detail=None, comments=None):
    """One SOCaaS alert (list record) -> the record the ingestion writes.

    ``detail`` is the get_alert_details record and ``comments`` the get_comment_list records, when
    the enrichment read them; None means the alert is written from the list values alone.
    Every raw key is kept, so the sourcedata snapshot stays the whole SOCaaS record.
    """
    item = dict(raw)
    det = detail or {}
    thread = [c for c in (comments or []) if isinstance(c, dict)]
    enriched = detail is not None

    device, recommendation = parse_device(raw.get("analysis_recommendation"))
    affected = raw.get("affected_endpoint") or ""
    closed = is_closed(raw.get("status"))

    indicators = [i for i in (det.get("indicators") or []) if isinstance(i, dict)]
    indicator_values = []
    for ind in indicators:
        value = str(ind.get("value") or "").strip()
        if value:
            indicator_values.append("{0} ({1})".format(value, ind.get("type") or "unknown"))
    thread_sorted = sorted(thread, key=lambda c: str(c.get("created_date") or ""), reverse=True)
    comment_lines = [
        ("{0} @ {1}".format(c.get("create_user") or "unknown", _utc_text(c.get("created_date"))),
         trim_text(clean_text(c.get("content")), COMMENT_LIMIT))
        for c in thread_sorted if clean_text(c.get("content"))]
    attachments = [a for a in (det.get("attachments") or []) if isinstance(a, dict)]
    attachment_names = []
    for att in attachments:
        file_part = att.get("file") if isinstance(att.get("file"), dict) else {}
        name = file_part.get("filename") or att.get("filename") or ""
        if name:
            attachment_names.append(str(name))

    card = {
        "title": raw.get("name") or "SOCaaS alert {0}".format(raw.get("id") or ""),
        "severity": raw.get("severity") or "Medium",
        "status": alert_status(raw.get("status")),
        "type": raw.get("type") or "",
        "summary": clean_text(raw.get("description")),
        "recommendation": recommendation,
        "rows": _details_rows(raw, det, enriched, device, affected),
        "indicators": indicator_values,
        "comments": comment_lines,
    }

    item.update({
        # FortiSOAR-ready values
        "description": render_card(card),
        "socaas_description": raw.get("description") or "",
        "alert_status": alert_status(raw.get("status")),
        "alert_type": alert_type(raw.get("type")),
        "alert_closure_reason": closure_reason(raw.get("status")),
        "alert_sla": sla_status(raw.get("sla")),
        "sourceTool": FSR_SOURCE_TOOL,
        "ticketID": str(raw.get("id") if raw.get("id") is not None else ""),
        "category": raw.get("type") or "",
        "subSource": clean_text(raw.get("client_name")),
        "instanceID": str(raw.get("fc_account_id") if raw.get("fc_account_id") is not None else ""),
        "escalationReason": clean_text(raw.get("escalation_path")),
        "alertDetectionDate": _epoch_or_blank(raw.get("created_date")),
        "firstSeen": _epoch_or_blank(det.get("detected_date")) if enriched else "",
        "resolveddate": _epoch_or_blank(raw.get("modified_date")) if closed else "",
        "closureNotes": clean_text(raw.get("closure_notes")),
        "attachmentNames": ", ".join(attachment_names)[:1000],
        "socaas_enriched": enriched,
        # the SOCaaS side the portal sync and the use-case playbooks read (unchanged keys)
        "socaas_events": det.get("events") or [],
        "socaas_indicators": indicators,
        "socaas_assets": det.get("assets") or [],
        "socaas_endpoints": det.get("endpoints") or [],
        "socaas_forensics": det.get("forensic_analysis") or [],
        "socaas_attachments": attachments,
        "socaas_detected_date": det.get("detected_date") or "",
        "socaas_escalation_date": det.get("escalation_date") or "",
        "socaas_comments": thread,
        "socaas_last_comment_date": max((str(c.get("created_date") or "") for c in thread), default=""),
    })
    item.update(_endpoint_fields(affected, device))
    return item


# -- rate pacing ------------------------------------------------------------------

class GetPacer:
    """Spaces GET calls so a run stays under the SOCaaS per-minute GET limit.

    ``wait()`` sleeps just long enough that consecutive calls are at least ``60 / per_minute``
    seconds apart. The clock and the sleep are injectable so the tests run without waiting.
    """

    def __init__(self, per_minute, clock=time.monotonic, sleep=time.sleep):
        self.interval = 60.0 / float(per_minute)
        self._clock = clock
        self._sleep = sleep
        self._last = None

    def wait(self):
        if self._last is not None:
            gap = self.interval - (self._clock() - self._last)
            if gap > 0:
                self._sleep(gap)
        self._last = self._clock()
