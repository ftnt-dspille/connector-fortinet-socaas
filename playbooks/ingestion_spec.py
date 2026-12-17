#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Fortinet FortiGuard SOCaaS.

Built from fsr_playbooks.ingestion_template (the framework's three-playbook chain: Init Macros,
Fetch, Ingest). Everything comes from the spec; there is no post-processing.

The use case: the alerts the Fortinet SOCaaS team escalates become FortiSOAR alerts, one per
SOCaaS alert, so the customer's SOC triages them in FortiSOAR next to their own sources.

* Fetch calls the connector's get_alert_list with the watermark window: created_date_from is the
  last-pull time (or now minus the backfill on a cold start), created_date_to is now minus the
  lag. The list endpoint has no paging, so Maximum Records Per Run is a cap the run refuses to
  exceed (the Within Cap step fails loudly rather than truncating).
* Enrich (the template's optional enrichment stage) runs between Fetch and Create Record: per
  fetched alert it calls Get Alert Details and Get Comment List and merges the SOCaaS side the
  list endpoint does not carry (correlations, detected/escalation dates, attachments, the
  comment thread) onto the draft, so a record is complete the moment it lands. Every connector
  step carries ignore_errors: a failed call degrades that alert to an un-enriched record, it
  never blocks the ingest.
* Create Record upserts on sourceId, the SOCaaS alert UUID, so a re-read of a window never
  duplicates.
* severity, status, name and description map from the alert; state is create-only, so local
  triage state is never reset.
* SOCaaS windows on the alert CREATION date, which never changes: a status change on the SOCaaS
  side does not re-enter the window. The scheduled half that keeps the moving parts (comments,
  status, severity, indicators, evidence, assets) current is the Sync playbook
  (``> Fortinet FortiGuard SOCaaS > Sync``): point a schedule at it (hourly is the documented
  interval). It walks every OPEN alert Ingest created, pulls the portal thread and detail, and
  applies the delta onto the records; the sourcedata snapshot is the dedup for everything it
  does.

Regenerate with the framework's interpreter (it owns the template and the ``yaml`` dumper):

    ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile both YAML sources into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = HERE / "ingestion.yaml"
INFO = ROOT / "info.json"

CONNECTOR = "fortinet-socaas"
LABEL = "Fortinet FortiGuard SOCaaS"
INGESTION_COLLECTION_NAME = "Sample - Fortinet FortiGuard SOCaaS Ingestion - 1.1.0"

# SOCaaS severities as the example queries show them (capitalized display
# values); both cases are mapped so a later API case change cannot drop an
# alert to the default.
SEVERITY_MAP = {
    "critical": "Critical",
    "Critical": "Critical",
    "high": "High",
    "High": "High",
    "medium": "Medium",
    "Medium": "Medium",
    "low": "Low",
    "Low": "Low",
    "informational": "Low",
    "Informational": "Low",
    "info": "Low",
    "Info": "Low",
}

# SOCaaS status values come back as display names ("Confirmed", "Closed
# (False Positive)"). Closed states (and the false-positive state) map to the
# FortiSOAR Closed status; everything else stays Open. The expression is
# case-insensitive so the update-endpoint's lowercase forms also map.
STATUS_EXPR = (
    "(\"Closed\" if ((vars.item.status | default('', true) | string | lower).startswith('closed') "
    "or (vars.item.status | default('', true) | string | lower) == 'false positive') else \"Open\")"
)

# Synthetic record: the Data Mapping preview and the offline mock both read it.
# Invented values only (sample.invalid domain), no real client or endpoint.
SAMPLE_ALERT = {
    "uuid": "00000000-0000-4000-8000-000000000001",
    "id": 40001,
    "name": "Sample SOCaaS alert (preview)",
    "severity": "High",
    "type": "Intrusion detection",
    "status": "Confirmed",
    "sla": "Met",
    "description": "Representative SOCaaS alert for the Data Mapping preview.",
    "closure_notes": "",
    "analysis_recommendation": "Review the affected endpoint and confirm containment.",
    "escalation_path": "email",
    "affected_endpoint": "sample-host.sample.invalid",
    "client_uuid": "00000000-0000-4000-8000-0000000000aa",
    "client_name": "sample-client@sample.invalid",
    "fc_account_id": 100001,
    "fc_client_name": "",
    "created_date": "2026-01-01T00:00:00Z",
    "modified_date": "2026-01-01T00:05:00Z",
    "self_fc_account_id": 100001,
    "mssp_fc_account_id": 100001,
}

NAME_TEMPLATE = (
    "{{ vars.item.name | default('SOCaaS alert ' ~ (vars.item.id | default('', true) | string), true) "
    "| truncate(250) }}"
)

_DESCRIPTION_BASE = (
    "SOCaaS alert {{ vars.item.id | default('', true) }} escalated by the Fortinet SOC. "
    "Type: {{ vars.item.type | default('unknown', true) | e }}. "
    "SLA: {{ vars.item.sla | default('unknown', true) | e }}. "
    "SOCaaS status: {{ vars.item.status | default('unknown', true) | e }}. "
    "Affected endpoint: {{ vars.item.affected_endpoint | default('none', true) | e }}. "
    "Escalation path: {{ vars.item.escalation_path | default('none', true) | e }}. "
    "Analysis recommendation: {{ vars.item.analysis_recommendation | default('none', true) | striptags | e }}. "
    "Client: {{ vars.item.client_name | default('none', true) | e }}. "
    "SOCaaS description: {{ vars.item.description | default('', true) | striptags | truncate(800) | e }}"
)

# Everything below reads the keys the Enrich playbook merges onto the draft
# (socaas_*); every one defaults, so the same template also renders for a run
# whose enrichment degraded (or for the wizard's mapping preview, which sees
# the raw Fetch records before Enrich).
_DESCRIPTION_ENRICHMENT = (
    "<br>Detected: {{ vars.item.socaas_detected_date | default('unknown', true) | e }}. "
    "Escalated: {{ vars.item.socaas_escalation_date | default('unknown', true) | e }}."
    "<br>Correlations from the SOCaaS portal: "
    "{{ vars.item.socaas_events | default([], true) | length }} event(s), "
    "{{ vars.item.socaas_indicators | default([], true) | length }} indicator(s), "
    "{{ vars.item.socaas_assets | default([], true) | length }} asset(s), "
    "{{ vars.item.socaas_endpoints | default([], true) | length }} endpoint(s), "
    "{{ vars.item.socaas_attachments | default([], true) | length }} attachment(s)."
    "<br>Indicators: "
    "{% set inds = vars.item.socaas_indicators | default([], true) %}"
    "{% set vals = [] %}"
    "{% for i in inds[:10] %}"
    "{% set _ = vals.append((i.value | default('?', true) | string ~ ' (' ~ (i.type | default('unknown', true) | string) ~ ')') | e) %}"
    "{% endfor %}"
    "{{ (vals | join(', ') | default('none', true)) | truncate(400) }}"
    "{% if inds | length > 10 %} and {{ inds | length - 10 }} more{% endif %}."
    "<br>SOCaaS comment thread ({{ vars.item.socaas_comments | default([], true) | length }} "
    "{% if vars.item.socaas_comments | default([], true) | length == 1 %}comment{% else %}comments{% endif %}"
    "{% if vars.item.socaas_comments | default([], true) | length > 5 %}, latest 5{% endif %}):"
    "{% set cs = vars.item.socaas_comments | default([], true) %}"
    "{% set lines = [] %}"
    "{% for c in cs[:5] %}"
    "{% set _ = lines.append("
    "(c.create_user | default('unknown', true) | string) | e ~ ' @ ' ~ (c.created_date | default('', true) | string) | e ~ ': '"
    "~ (c.content | default('', true) | striptags | truncate(300) | e)"
    ") %}"
    "{% endfor %}"
    "{% for l in lines %}<br>{{ l }}{% endfor %}"
)

DESCRIPTION_TEMPLATE = _DESCRIPTION_BASE + _DESCRIPTION_ENRICHMENT

FETCH_DESCRIPTION = (
    "Reads the last-pull-time watermark and fetches the SOCaaS alerts the Fortinet SOC team "
    "escalated since then (Get Alert List, windowed on created_date). The rest of the chain is "
    "the framework's ingestion pattern."
)

FETCH_COMMENT = (
    "Get Alert List on the SOCaaS Portal API: created_date_from is the watermark (or now minus "
    "the backfill on a cold start), created_date_to is now minus the lag, so an alert still "
    "moving in the SOCaaS portal is not read until it has settled. When the wizard's optional "
    "Client UUID is set (MSSP), the call scopes the list to that client. The endpoint has no "
    "paging, so Maximum Records Per Run is a hard cap the run refuses to exceed. Create Record "
    "upserts on sourceId (the SOCaaS alert UUID); state is create-only, so local triage is never "
    "reset. SOCaaS windows on the creation date, which never changes: a status change on the "
    "SOCaaS side does not re-enter the window, so ingestion is create-only by design."
)

FETCH_START_FIELDS = [
    {"title": "Client UUID (MSSP only)", "required": False, "editable": True, "visible": True,
     "type": "text", "name": "client_uuid", "value": "",
     "tooltip": "Optional. For MSSP accounts only: scope ingestion to one client, by its UUID "
                "from the Get Client List operation. Leave empty to ingest every alert the "
                "account can see."},
]

# The merge: iterate the drafts by position and stitch the matching detail and
# comment envelopes (the looped steps return one result per draft, in order)
# onto each draft as socaas_* keys. A failed call leaves that draft's piece at
# its default, so one bad alert never blocks the window.
MERGE_ENRICHMENT = (
    "{% set details = vars.steps.Get_Alert_Details | default([], true) %}"
    "{% set comments = vars.steps.Get_Comment_Thread | default([], true) %}"
    "{% set out = [] %}"
    "{% for d in vars.input.params.drafts | default([], true) %}"
    "{% set nd = {} %}"
    "{% set _ = nd.update(d) %}"
    "{% set det = details[loop.index0].data | default({}, true) %}"
    "{% set com = comments[loop.index0].data | default([], true) %}"
    "{% set wm = (com | map(attribute='created_date') | list | max) if com else '' %}"
    "{% set _ = nd.update({"
    "'socaas_events': det.events | default([], true), "
    "'socaas_indicators': det.indicators | default([], true), "
    "'socaas_assets': det.assets | default([], true), "
    "'socaas_endpoints': det.endpoints | default([], true), "
    "'socaas_forensics': det.forensic_analysis | default([], true), "
    "'socaas_attachments': det.attachments | default([], true), "
    "'socaas_detected_date': det.detected_date | default('', true), "
    "'socaas_escalation_date': det.escalation_date | default('', true), "
    "'socaas_comments': com, "
    "'socaas_last_comment_date': wm"
    "}) %}"
    "{% set _ = out.append(nd) %}"
    "{% endfor %}"
    "{{ out }}"
)

# -- the Enrich playbook (pre-create enrichment) --------------------------------
# The template hands the Enrich playbook the fetched drafts as
# vars.input.params.drafts. Both connector steps loop over the drafts
# (for_each / vars.item), keyed on the draft's uuid -- the SOCaaS alert UUID.
# ignore_errors on both: a failed call leaves that alert's enrichment empty
# (the description renders its defaults) instead of failing the whole ingest.
# Each mock_result is the operation's real output shape, so the chain stays
# exercisable offline (tests validate the shapes against typed/models.py).

ENRICH_DETAILS_MOCK = {
    "uuid": "00000000-0000-4000-8000-000000000001",
    "id": 40001,
    "name": "Sample SOCaaS alert",
    "severity": "High",
    "type": "Intrusion detection",
    "status": "Confirmed",
    "sla": "Met",
    "description": "<p>Representative SOCaaS alert detail.</p>",
    "client_uuid": "00000000-0000-4000-8000-0000000000aa",
    "client_name": "sample-client@sample.invalid",
    "detected_date": "2026-01-01T00:00:00Z",
    "escalation_date": "2026-01-01T00:05:00Z",
    "events": [{"uuid": "evt-1", "type": "IPS"}],
    "indicators": [{"value": "203.0.113.9", "type": "ip"}],
    "assets": [{"name": "sample-asset"}],
    "endpoints": [{"name": "sample-endpoint"}],
    "event_users": [],
    "forensic_analysis": [],
    "attachments": [],
    "alerts": [],
}

ENRICH_COMMENTS_MOCK = [
    {"content": "comment from the SOCaaS portal", "tag": "",
     "create_user": "soc-analyst@fortinet.example",
     "created_date": "2026-01-01T00:10:00.000000Z"},
]

# Per fetched alert: one Get Alert Details call and one Get Comment List call,
# run sequentially (parallel: false) so a backfill never slams the SOCaaS
# rate limits (100 GET/minute per source IP).
ENRICHMENT_STEPS = [
    {
        "name": "Get Alert Details",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "get_alert_details",
        "config": "",
        "comment": "The full SOCaaS alert for this draft: correlated events, indicators, "
                   "assets, endpoints, forensic analysis and attachments. ignore_errors: a "
                   "failed call degrades this alert to an un-enriched record.",
        "params": {"alert_uuid": "{{ vars.item.uuid }}"},
        "for_each": {"item": "{{ vars.input.params.drafts }}", "parallel": False, "condition": ""},
        "ignore_errors": True,
        "mock_result": ENRICH_DETAILS_MOCK,
        "next": "Get Comment Thread",
    },
    {
        "name": "Get Comment Thread",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "get_comment_list",
        "config": "",
        "comment": "The SOCaaS-side comment thread for this draft. An empty list is a normal "
                   "answer (no comments yet). ignore_errors for the same reason as above.",
        "params": {"module": "alerts", "uuid": "{{ vars.item.uuid }}"},
        "for_each": {"item": "{{ vars.input.params.drafts }}", "parallel": False, "condition": ""},
        "ignore_errors": True,
        "mock_result": ENRICH_COMMENTS_MOCK,
        "next": "Merge Enrichment",
    },
    {
        "name": "Merge Enrichment",
        "type": "set_variable",
        "comment": "Stitches the per-alert details and comments back onto their drafts by "
                   "position (the two looped steps return one envelope per draft, in order). "
                   "Sets vars.enriched_records, which the template's Return step hands back to "
                   "Ingest; Create Record maps the socaas_* keys into the description and "
                   "sourceData carries the whole enriched draft. socaas_last_comment_date (the "
                   "newest SOCaaS comment seen) is the watermark the Sync from Portal playbook "
                   "advances -- an empty value means nothing was mirrored yet, so the first "
                   "sync mirrors the whole thread.",
        "vars": {"enriched_records": MERGE_ENRICHMENT},
    },
]


ENRICHMENT_DESCRIPTION = (
    "Pulls the SOCaaS side the list endpoint does not carry, per fetched alert: the full "
    "alert detail (correlated events, indicators, assets, endpoints, forensic analysis, "
    "attachments) and the SOCaaS comment thread, and merges both onto the drafts Create "
    "Record is about to write. Both connector calls loop over the drafts with ignore_errors, "
    "so a failed call degrades that alert to an un-enriched record instead of blocking the "
    "ingest. The description mapping renders the enriched keys; sourceData carries the whole "
    "enriched draft, including the comment-thread watermark (socaas_last_comment_date) the "
    "sync playbook advances."
)


# -- the Sync playbook (the scheduled half of ingestion) ------------------------
# Ingest windows on the SOCaaS alert's CREATION date, which never changes, so
# records that keep moving after creation -- comments, status, severity, the
# SOC's correlated indicators and evidence -- never re-enter the fetch window.
# Sync is the other half: point a schedule at it (hourly is the documented
# interval) and it walks every OPEN alert Ingest created, pulls the portal
# side (thread + detail, the same two GETs Enrich makes), and applies the
# delta onto the records:
#
#   * portal comments land on the alert, analyst comments reach the portal
#     (the proven three-sided loop prevention, unchanged: attribution markers
#     plus content matching; the thread GET stays strict because the local
#     comparison IS the loop prevention);
#   * the portal closing an alert closes the FortiSOAR alert (the portal owns
#     the escalation lifecycle) -- the check is independent of the drift
#     note, so an alert the portal closed before this playbook shipped still
#     closes on its first sync;
#   * severity and name drift update the record; values are normalized
#     through the picklists, so a run that finds no drift writes the same
#     value back and a re-run is a no-op;
#   * indicators the SOC correlated since the last look are appended to the
#     description -- the field the platform's indicator-extraction automation
#     reads -- so extraction stays the platform's job, not ours;
#   * new portal attachments are downloaded, stored, wrapped and linked (the
#     old Fetch Evidence machinery), capped per run; only successful
#     downloads are marked fetched, so a failed download retries next run;
#   * SOCaaS assets and endpoints become asset records (find-or-create on
#     name) linked to the alert when the alerts module has the assets
#     relationship -- boxes without the field still get the records, and the
#     run summary says so.
#
# The sourcedata snapshot drives every diff: the fresh detail merged into it
# marks comments, fields, indicators and assets seen, so the next run is a
# no-op until the portal moves again.

SYNC_MAX_FILES_PER_RUN = 10
SYNC_MAX_INDICATORS_PER_NOTE = 25
SYNC_MAX_FILE_ATTEMPTS = 3

_SYNC_STATUS_DISPLAY = (
    "((a.status.itemValue if a.status is mapping else a.status) | default('', true) | string)"
)

# The whole diff in one expression. Positions stitch the looped connector
# results back to their alerts (every loop runs in record order); the sourcedata
# snapshot (the enriched draft Ingest wrote) is the dedup for all of it.
BUILD_SYNC_JOBS = (
    "{%- set alerts = vars.steps.Get_SOCaaS_Alerts | default([], true) -%}"
    "{%- set threads = vars.steps.Get_Portal_Threads | default([], true) -%}"
    "{%- set details = vars.steps.Get_Portal_Details | default([], true) -%}"
    "{%- set pulls = [] -%}"
    "{%- set pushes = [] -%}"
    "{%- set updates = [] -%}"
    "{%- set file_jobs = [] -%}"
    "{%- set pending_files = [] -%}"
    "{%- set dead_files = [] -%}"
    "{%- set asset_pairs = [] -%}"
    "{%- set asset_names = [] -%}"
    "{%- set skipped = [] -%}"
    "{%- set opens = [] -%}"
    "{%- for a in alerts -%}"
    "{%- set disp = " + _SYNC_STATUS_DISPLAY + " -%}"
    "{%- set disp = ('' if disp.startswith('/') else disp) -%}"
    "{%- if (not disp) or ((disp | lower) == 'open') -%}"
    "{%- set _ = opens.append(1) -%}"
    "{%- set thread = (threads[loop.index0].data | default([], true)) if loop.index0 < (threads | length) else [] -%}"
    "{%- set det = (details[loop.index0].data | default({}, true)) if loop.index0 < (details | length) else {} -%}"
    "{%- set local = a.comments | default([], true) -%}"
    "{%- set bad = [] -%}"
    "{%- for l in local %}{% if l is not mapping or l.content is not defined %}{% set _ = bad.append(l) %}{% endif %}{% endfor -%}"
    "{%- set texts = [] -%}"
    "{%- for c in thread %}{% set _ = texts.append(c.content | default('', true) | striptags | trim) %}{% endfor -%}"
    "{%- if bad -%}"
    "{%- set _ = skipped.append(a.sourceId | default('', true) | string) -%}"
    "{%- else -%}"
    "{%- for c in thread -%}"
    "{%- set ctext = c.content | default('', true) | striptags | trim -%}"
    "{%- if 'From FortiSOAR ·' not in ctext and ctext | length > 0 -%}"
    "{%- set marker = 'Synced from SOCaaS · ' ~ (c.create_user | default('unknown', true) | string) ~ ' · ' ~ (c.created_date | default('', true) | string) -%}"
    "{%- set seen = [] -%}"
    "{%- for l in local %}{% if marker in (l.content | default('', true) | string) %}{% set _ = seen.append(l) %}{% endif %}{% endfor -%}"
    "{%- if not seen -%}"
    "{%- set _ = pulls.append({'alert_iri': a['@id'], 'content': '<p><em>' ~ (marker | e) ~ '</em></p><p>' ~ (ctext | e) ~ '</p>'}) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- for l in local -%}"
    "{%- set lraw = l.content | default('', true) | string -%}"
    "{%- set ltext = lraw | striptags | trim -%}"
    "{%- set pushed = [] -%}"
    "{%- for t in texts %}{% if ltext | length > 0 and (('From FortiSOAR · ' ~ ltext) in t) %}{% set _ = pushed.append(t) %}{% endif %}{% endfor -%}"
    "{%- if 'Synced from SOCaaS · ' not in lraw and ltext | length > 0 and not pushed -%}"
    "{%- set _ = pushes.append({'portal_uuid': a.sourceId | default('', true) | string, 'content': 'From FortiSOAR · ' ~ ltext}) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- if det -%}"
    "{%- set snap = {} -%}"
    "{%- set raw = a.sourcedata | default('', true) | string -%}"
    "{%- if raw.startswith('{') %}{% set snap = raw | from_json | default({}, true) %}{% endif -%}"
    "{%- set merged = {} -%}"
    "{%- set _ = merged.update(snap) -%}"
    "{%- set _ = merged.update(det) -%}"
    "{%- set _ = merged.update({'socaas_events': det.events | default([], true), "
    "'socaas_indicators': det.indicators | default([], true), "
    "'socaas_assets': det.assets | default([], true), "
    "'socaas_endpoints': det.endpoints | default([], true), "
    "'socaas_forensics': det.forensic_analysis | default([], true), "
    "'socaas_attachments': det.attachments | default([], true), "
    "'socaas_detected_date': det.detected_date | default('', true), "
    "'socaas_escalation_date': det.escalation_date | default('', true), "
    "'socaas_comments': thread, "
    "'socaas_last_comment_date': ((thread | map(attribute='created_date') | list | max) if thread else '')}) -%}"
    "{%- set flags = [] -%}"
    "{%- set oldstat = snap.status | default('', true) | string -%}"
    "{%- set newstat = det.status | default('', true) | string -%}"
    "{%- if oldstat and newstat and ((oldstat | lower) != (newstat | lower)) -%}"
    "{%- set _ = pulls.append({'alert_iri': a['@id'], 'content': '<p><em>Synced from SOCaaS · status sync · ' ~ (det.modified_date | default('', true) | string | e) ~ '</em></p><p>SOCaaS status changed from ' ~ (oldstat | e) ~ ' to ' ~ (newstat | e) ~ '.</p>'}) -%}"
    "{%- set _ = flags.append('status') -%}"
    "{%- endif -%}"
    "{%- set dstat = newstat | lower -%}"
    "{%- set isclose = (dstat.startswith('closed') or dstat == 'false positive') -%}"
    "{%- if isclose %}{% set _ = flags.append('close') %}{% endif -%}"
    "{%- set sevold = ((a.severity.itemValue if a.severity is mapping else a.severity) | default('', true) | string) -%}"
    "{%- set sevold = ('' if sevold.startswith('/') else sevold) -%}"
    "{%- set sevnew = det.severity | default('', true) | string -%}"
    "{%- set sevchanged = (sevnew | length > 0) and (sevold | length > 0) and ((sevold | lower) != (sevnew | lower)) -%}"
    "{%- if sevchanged %}{% set _ = flags.append('severity') %}{% endif -%}"
    "{%- set sevcur = (sevold if (sevold | length > 0) else sevnew) -%}"
    "{%- set newname = det.name | default('', true) | string -%}"
    "{%- set namechanged = (newname | length > 0) and (newname != (a.name | default('', true) | string)) -%}"
    "{%- if namechanged %}{% set _ = flags.append('name') %}{% endif -%}"
    "{%- set seenkeys = [] -%}"
    "{%- for i in snap.socaas_indicators | default([], true) %}{% if i is mapping %}{% set _ = seenkeys.append(((i.value | default('', true) | string) ~ '|' ~ (i.type | default('', true) | string))) %}{% endif %}{% endfor -%}"
    "{%- set newinds = [] -%}"
    "{%- for i in det.indicators | default([], true) -%}"
    "{%- if i is mapping -%}"
    "{%- set v = i.value | default('', true) | string -%}"
    "{%- set k = v ~ '|' ~ (i.type | default('', true) | string) -%}"
    "{%- if v and (k not in seenkeys) -%}"
    "{%- set _ = newinds.append(v) -%}"
    "{%- set _ = seenkeys.append(k) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- set newdesc = '' -%}"
    "{%- if newinds -%}"
    "{%- set cap = vars.max_indicators_per_note | default(25, true) | int -%}"
    "{%- set vals = newinds[:cap] -%}"
    "{%- set more = (newinds | length) - (vals | length) -%}"
    "{%- set newdesc = '<br>SOCaaS indicators (portal sync): ' ~ (vals | join(', ')) ~ ((', and ' ~ more ~ ' more') if more > 0 else '') -%}"
    "{%- set _ = flags.append('indicators') -%}"
    "{%- endif -%}"
    "{%- set fetched = snap.socaas_files_fetched | default([], true) -%}"
    "{%- set failedmap = snap.socaas_files_failed | default({}, true) -%}"
    "{%- for f in det.attachments | default([], true) -%}"
    "{%- if f is mapping -%}"
    "{%- set fl = (f.file if f.file is mapping else f) -%}"
    "{%- set fu = fl.portal_uuid | default('', true) | string -%}"
    "{%- if fu and (fu not in fetched) and (fu not in pending_files) -%}"
    "{%- set fentry = failedmap.get(fu, {}) if (failedmap is mapping) else {} -%}"
    "{%- set attempts = (fentry.attempts if fentry is mapping else 0) | default(0, true) | int -%}"
    "{%- if attempts >= (vars.max_file_attempts | default(3, true) | int) -%}"
    "{%- set _ = dead_files.append(fu) -%}"
    "{%- else -%}"
    "{%- set _ = file_jobs.append({'alert_iri': a['@id'], 'alert_uuid': a.sourceId | default('', true) | string, 'file': fl}) -%}"
    "{%- set _ = pending_files.append(fu) -%}"
    "{%- set _ = flags.append('file:' ~ fu) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- set written = snap.socaas_assets_written | default([], true) -%}"
    "{%- set anames = [] -%}"
    "{%- for x in det.assets | default([], true) %}{% if x is mapping %}{% set _ = anames.append(x.name | default('', true) | string) %}{% endif %}{% endfor -%}"
    "{%- for x in det.endpoints | default([], true) %}{% if x is mapping %}{% set _ = anames.append(x.name | default('', true) | string) %}{% endif %}{% endfor -%}"
    "{%- for n in anames -%}"
    "{%- if n and (n not in written) and (n not in asset_names) -%}"
    "{%- set _ = asset_names.append(n) -%}"
    "{%- endif -%}"
    "{%- if n and (n not in written) -%}"
    "{%- set _ = asset_pairs.append({'alert_iri': a['@id'], 'name': n}) -%}"
    "{%- set _ = flags.append('asset:' ~ n) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- if flags -%}"
    "{%- set upd = {'alert_iri': a['@id'], 'snapshot': merged, 'close': isclose, "
    "'name': (newname if namechanged else (a.name | default('', true) | string)), "
    "'severity': (sevnew if sevchanged else sevcur), "
    "'description': ((a.description | default('', true) | string) ~ newdesc if newdesc else (a.description | default('', true) | string)), "
    "'has_assets_field': ('assets' in a), 'existing_assets': (a.assets | default([], true))} -%}"
    "{%- set _ = updates.append(upd) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- set capped = file_jobs[:vars.max_files_per_run | default(10, true) | int] -%}"
    "{%- set deferred = (file_jobs | length) - (capped | length) -%}"
    "{%- set file_uuids = [] -%}"
    "{%- for j in capped %}{% set _ = file_uuids.append(j.file.portal_uuid | default('', true) | string) %}{% endfor -%}"
    "{{ {'alerts': alerts | length, 'opens': opens | length, 'pulls': pulls, 'pushes': pushes, 'updates': updates, "
    "'file_jobs': capped, 'file_uuids': file_uuids, 'deferred_files': deferred, 'asset_pairs': asset_pairs, "
    "'asset_names': asset_names, 'skipped': skipped, 'dead_files': dead_files} }}"
)

BUILD_STORE_JOBS = (
    "{%- set step = vars.steps.Download_Evidence | default({}, true) -%}"
    "{%- set outage = not (step is mapping and step.data is defined) -%}"
    "{%- set items = (step.data | default([], true)) if (not outage) else [] -%}"
    "{%- set byuuid = {} -%}"
    "{%- for j in vars.sync_jobs.file_jobs | default([], true) -%}"
    "{%- set _ = byuuid.update({(j.file.portal_uuid | default('', true) | string): j}) -%}"
    "{%- endfor -%}"
    "{%- set jobs = [] -%}"
    "{%- set fetched = [] -%}"
    "{%- set failures = [] -%}"
    "{%- if outage -%}"
    "{%- for j in vars.sync_jobs.file_jobs | default([], true) -%}"
    "{%- set _ = failures.append({'uuid': (j.file.portal_uuid | default('', true) | string), "
    "'error': 'download step failed (connector error) - the batch download never answered', "
    "'ledger': False}) -%}"
    "{%- endfor -%}"
    "{%- else -%}"
    "{%- for it in items -%}"
    "{%- if it is mapping -%}"
    "{%- set fu = it.portal_uuid | default('', true) | string -%}"
    "{%- set j = byuuid.get(fu, {}) if byuuid is mapping else {} -%}"
    "{%- if it.ok -%}"
    "{%- set _ = jobs.append({'alert_iri': j.alert_iri | default('', true), 'alert_uuid': j.alert_uuid | default('', true), "
    "'file_uuid': fu, "
    "'b64': it.file_content | default('', true) | string, "
    "'filename': it.filename | default('socaas-evidence.bin', true) | string, "
    "'mime': it.content_type | default('application/octet-stream', true) | string}) -%}"
    "{%- if fu %}{% set _ = fetched.append(fu) %}{% endif -%}"
    "{%- else -%}"
    "{%- set _ = failures.append({'uuid': fu, "
    "'error': (it.error | default('', true) | string) | trim | truncate(160, true, '...'), "
    "'ledger': True}) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- endif -%}"
    "{{ {'jobs': jobs, 'fetched': fetched, "
    "'failed': (failures | map(attribute='uuid') | list), 'failures': failures, 'outage': outage} }}"
)

BUILD_LINK_JOBS = (
    "{%- set wraps = vars.steps.Wrap_Attachments | default([], true) -%}"
    "{%- set jobs = vars.store_jobs.jobs | default([], true) -%}"
    "{%- set links = [] -%}"
    "{%- for j in jobs -%}"
    "{%- set w = wraps[loop.index0] if loop.index0 < (wraps | length) else {} -%}"
    # the for_each envelope wraps the record under data (live-verified run 4579:
    # the wrap envs are {data: {...attachment...}, status: Success}); a bare
    # record (no data key) still links
    "{%- set rec = (w.data if (w is mapping and w.data is defined and w.data is mapping) else w) -%}"
    "{%- set iri = (rec['@id'] | default('', true) | string) if rec is mapping else '' -%}"
    "{%- if iri -%}"
    "{%- set _ = links.append({'attachment_iri': iri, 'alert_iri': j.alert_iri}) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{{ {'links': links} }}"
)

BUILD_ASSET_PLAN = (
    "{%- set finds = vars.steps.Find_Assets | default([], true) -%}"
    "{%- set byname = {} -%}"
    "{%- set missing = [] -%}"
    "{%- for n in vars.sync_jobs.asset_names | default([], true) -%}"
    "{%- set r = finds[loop.index0] if loop.index0 < (finds | length) else {} -%}"
    # for_each envelope: the rows live under data ({"Error message": ...} when
    # the iteration failed - then rows stays empty and the name goes to missing)
    "{%- set rd = (r.data if (r is mapping and r.data is defined) else r) -%}"
    # NB jinja2's `is sequence` is True for dicts (len + __getitem__) - an
    # error envelope would slip through and then blow up on rows[0]; the
    # mapping test is what keeps error envs out
    "{%- set rows = (rd if (rd is sequence and rd is not string and rd is not mapping) else []) -%}"
    "{%- set iri = ((rows[0]['@id'] | default('', true) | string)) if rows else '' -%}"
    "{%- if iri -%}"
    "{%- set _ = byname.update({n: iri}) -%}"
    "{%- else -%}"
    "{%- set _ = missing.append(n) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{{ {'byname': byname, 'missing': missing} }}"
)

RESOLVE_UPDATES = (
    "{%- set ups = vars.sync_jobs.updates | default([], true) -%}"
    "{%- set created = vars.steps.Create_Missing_Assets | default([], true) -%}"
    "{%- set byname = vars.asset_plan.byname | default({}, true) -%}"
    "{%- set missing = vars.asset_plan.missing | default([], true) -%}"
    "{%- for i in range(missing | length) -%}"
    "{%- set c = created[i] if i < (created | length) else {} -%}"
    # for_each envelope: the created record lives under data
    "{%- set cd = (c.data if (c is mapping and c.data is defined) else c) -%}"
    "{%- set iri = (cd['@id'] | default('', true) | string) if cd is mapping else '' -%}"
    "{%- if (not iri) and cd is mapping -%}"
    "{%- set cu = cd.uuid | default('', true) | string -%}"
    "{%- if cu %}{% set iri = '/api/3/assets/' ~ cu %}{% endif -%}"
    "{%- endif -%}"
    "{%- if iri %}{% set _ = byname.update({missing[i]: iri}) %}{% endif -%}"
    "{%- endfor -%}"
    "{%- set out = [] -%}"
    "{%- set links = [] -%}"
    "{%- for u in ups -%}"
    "{%- set snap = u.snapshot | default({}, true) -%}"
    "{%- set myfetched = [] -%}"
    "{%- for j in vars.store_jobs.jobs | default([], true) -%}"
    "{%- if (j.alert_iri == u.alert_iri) and (j.file_uuid | default('', true) | string) -%}"
    "{%- set _ = myfetched.append(j.file_uuid) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- if myfetched -%}"
    "{%- set _ = snap.update({'socaas_files_fetched': (snap.socaas_files_fetched | default([], true)) + myfetched}) -%}"
    "{%- endif -%}"
    "{%- set myfailed = {} -%}"
    "{%- for fl in vars.store_jobs.failures | default([], true) -%}"
    "{%- if fl is mapping and (fl.ledger | default(False, true)) -%}"
    "{%- set fu = fl.uuid | default('', true) | string -%}"
    "{%- if fu -%}"
    "{%- for j in vars.sync_jobs.file_jobs | default([], true) -%}"
    "{%- if (j.file.portal_uuid | default('', true) | string) == fu and (j.alert_iri == u.alert_iri) -%}"
    "{%- set oldmap = snap.socaas_files_failed | default({}, true) -%}"
    "{%- set prev = oldmap.get(fu, {}) if oldmap is mapping else {} -%}"
    "{%- set pa = (prev.attempts if prev is mapping else 0) | default(0, true) | int -%}"
    "{%- set _ = myfailed.update({fu: {'attempts': pa + 1, 'error': fl.error | default('', true) | string}}) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- if myfailed -%}"
    "{%- set oldfailed = snap.socaas_files_failed | default({}, true) -%}"
    "{%- set mergedfailed = (oldfailed if oldfailed is mapping else {}) -%}"
    "{%- set _ = mergedfailed.update(myfailed) -%}"
    "{%- set _ = snap.update({'socaas_files_failed': mergedfailed}) -%}"
    "{%- endif -%}"
    "{%- set mynames = [] -%}"
    "{%- set myiris = [] -%}"
    "{%- for p in vars.sync_jobs.asset_pairs | default([], true) -%}"
    "{%- if p.alert_iri == u.alert_iri -%}"
    "{%- set iri = byname[p.name] | default('', true) | string -%}"
    "{%- if iri -%}"
    "{%- set _ = mynames.append(p.name) -%}"
    "{%- set _ = myiris.append(iri) -%}"
    "{%- endif -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{%- if mynames -%}"
    "{%- set _ = snap.update({'socaas_assets_written': (snap.socaas_assets_written | default([], true)) + mynames}) -%}"
    "{%- endif -%}"
    "{%- set _ = out.append({'alert_iri': u.alert_iri, 'sourcedata': snap | toJSON, "
    "'name': u.name, 'severity': u.severity, 'description': u.description, "
    "'status': ('Closed' if u.close else 'Open')}) -%}"
    "{%- if u.has_assets_field and myiris -%}"
    "{%- set _ = links.append({'alert_iri': u.alert_iri, 'iris': (u.existing_assets | default([], true)) + myiris}) -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{{ {'updates': out, 'asset_links': links} }}"
)

SYNC_STEPS = [
    {
        "name": "Get SOCaaS Alerts",
        "type": "find_record",
        "module": "alerts",
        "comment": "Every alert the ingestion created, OPEN only. Its Create Record writes "
                   "sourceId AND source, and both filters are needed - other sources can write "
                   "a sourceId too (a FortiSIEM event UUID, say), and calling the portal with "
                   "that would fail the run. The open-only scope is applied against each "
                   "record's own status display value in Build Sync Jobs rather than as a "
                   "picklist filter here: picklist query semantics differ per box, and a "
                   "client-side check cannot silently match nothing. relationships: true "
                   "expands each alert's comments (the local side of the comment dedup) and "
                   "carries the fields the diff reads. 200 is the ceiling; raise it with the "
                   "schedule interval if the open volume grows past it.",
        "limit": 200,
        "max_relations": 200,
        "relationships": True,
        "filters": [
            {"field": "sourceId", "operator": "neq", "value": ""},
            {"field": "source", "operator": "eq", "value": "Fortinet FortiGuard SOCaaS"},
        ],
        "next": "Configuration",
    },
    {
        "name": "Configuration",
        "type": "set_variable",
        "comment": "The sync's knobs. Edit here: how many portal files one run may download "
                   "(the rest stay pending and retry on the next run), how many new "
                   "indicators one description line may carry (the rest are named as a count), "
                   "and how many runs a file may fail its download before the sync gives up "
                   "on it (the portal purges old attachments - a RecordNotFound file retries "
                   "twice more, then drops out of scope and is reported in every summary "
                   "until someone clears it from the snapshot).",
        "vars": {"max_files_per_run": SYNC_MAX_FILES_PER_RUN,
                 "max_indicators_per_note": SYNC_MAX_INDICATORS_PER_NOTE,
                 "max_file_attempts": SYNC_MAX_FILE_ATTEMPTS},
        "next": "Get Portal Threads",
    },
    {
        "name": "Get Portal Threads",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "get_comment_list",
        "config": "",
        "comment": "One GET per alert, in the same order as Get SOCaaS Alerts, so the later "
                   "steps stitch the two lists back together by position. No ignore_errors ON "
                   "PURPOSE: the local-vs-portal comparison IS the loop prevention - running "
                   "with an empty thread for one alert would re-push that alert's whole local "
                   "thread as duplicates. A failed run is the safe failure; the next schedule "
                   "run picks the window back up.",
        "params": {"module": "alerts", "uuid": "{{ vars.item }}"},
        "for_each": {
            "item": "{{ vars.steps.Get_SOCaaS_Alerts | map(attribute='sourceId') | list }}",
            "condition": "",
        },
        "mock_result": [{
            "content": "comment from the SOCaaS portal",
            "tag": "",
            "create_user": "soc-analyst@fortinet.example",
            "created_date": "2026-03-06T19:39:55.411706Z",
        }],
        "next": "Get Portal Details",
    },
    {
        "name": "Get Portal Details",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "get_alert_details",
        "config": "",
        "comment": "One GET per alert: the detail the whole non-comment diff reads (status, "
                   "severity, name, indicators, attachments, assets). ignore_errors ON "
                   "PURPOSE, and the asymmetry with Get Portal Threads is deliberate: a "
                   "missed thread would corrupt the push dedup (duplicates), while a missed "
                   "detail only means no drift check for that alert this round.",
        "params": {"alert_uuid": "{{ vars.item }}"},
        "for_each": {
            "item": "{{ vars.steps.Get_SOCaaS_Alerts | map(attribute='sourceId') | list }}",
            "condition": "",
        },
        "ignore_errors": True,
        "mock_result": {
            "data": {
                "uuid": "3a90b295-c110-4333-a361-469789cb5b16",
                "id": 43871,
                "name": "Sample SOCaaS alert",
                "status": "Confirmed",
                "severity": "High",
                "sla": "Met",
                "description": "<p>Representative SOCaaS alert detail.</p>",
                "client_uuid": "00000000-0000-4000-8000-0000000000aa",
                "client_name": "sample-client@sample.invalid",
                "detected_date": "2026-01-01T00:00:00Z",
                "escalation_date": "2026-01-01T00:05:00Z",
                "modified_date": "2026-01-01T00:05:00Z",
                "events": [{"uuid": "evt-1", "type": "IPS"}],
                "indicators": [{"value": "203.0.113.9", "type": "ip"}],
                "assets": [{"name": "sample-asset"}],
                "endpoints": [{"name": "sample-endpoint"}],
                "event_users": [],
                "forensic_analysis": [],
                "attachments": [{"portal_uuid": "att-0001", "filename": "evidence.zip"}],
                "alerts": [],
            }
        },
        "next": "Build Sync Jobs",
    },
    {
        "name": "Build Sync Jobs",
        "type": "set_variable",
        "comment": "The whole diff in one expression: comments both ways (three-sided loop "
                   "prevention), the status-drift note, the close (independent of the note, so "
                   "a portal closure is applied even when the note already fired), severity "
                   "and name drift, new indicators for the description line, new attachments "
                   "for the download cap, and new asset names for find-or-create. Everything "
                   "keys off the alert's sourcedata snapshot, so a re-run is a no-op until "
                   "the portal moves. Alerts whose local comments are unreadable are skipped, "
                   "not failed.",
        "vars": {"sync_jobs": BUILD_SYNC_JOBS},
        "next": "Mirror to FortiSOAR",
    },
    {
        "name": "Mirror to FortiSOAR",
        "type": "create_record",
        "module": "comments",
        "comment": "Writes the pull list as real comments on the alert, attribution line "
                   "first so the analyst sees who said what on the portal and when. One "
                   "comment per job; ignore_errors is safe here BECAUSE of the marker - a "
                   "mirror that failed to write simply does not exist locally, so the next "
                   "run re-attempts it instead of duplicating.",
        "for_each": {"item": "{{ vars.sync_jobs.pulls | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "fields": {
            "content": "{{ vars.item.content }}",
            "alerts": ["{{ vars.item.alert_iri }}"],
        },
        "mock_result": {
            "uuid": "00000000-0000-4000-8000-0000000000m1",
            "content": "<p><em>Synced from SOCaaS · soc-analyst@fortinet.example · "
                       "2026-03-06T19:39:55.411706Z</em></p><p>comment from the SOCaaS "
                       "portal</p>",
            "createUser": "APIuser(93f11d7d-fef2-48ad-98d5-2917833a9133)",
            "createDate": "2026-03-06T19:45:00.000000Z",
        },
        "next": "Download Evidence",
    },
    {
        "name": "Download Evidence",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "download_files",
        "config": "",
        "comment": "ONE batched call for every pending portal attachment (capped by "
                   "Configuration): the connector returns one outcome per uuid, in order - "
                   "ok=true carries the file bytes, ok=false carries the portal's error "
                   "text. This is deliberately NOT a for_each loop: live-verified on 8.0.1, "
                   "a partially-failed for_each connector step collapses its result into a "
                   "single error object, which would lose the successful downloads and let "
                   "one dead file's failures eventually retire downloadable ones through "
                   "the retry ledger. A total step failure (connector outage) reads as no "
                   "data envelope: Build Store Jobs counts every job failed but flags them "
                   "ledger=false, so an outage never advances the attempt ledger - the "
                   "files simply retry when the connector is back. The downloadable uuid is "
                   "the FILE's portal uuid - the attachment record's own portal_uuid is a "
                   "different record and the portal answers RecordNotFound for it "
                   "(live-verified: the portal's attachment entry carries BOTH - the "
                   "record's at the top level, the file's nested under file).",
        "params": {
            "files": "{{ vars.sync_jobs.file_uuids | default([], true) | toJSON }}",
        },
        "mock_result": [
            {
                "portal_uuid": "att-0001",
                "ok": True,
                "filename": "sample-evidence.png",
                "content_type": "image/png",
                "file_content": "c2FtcGxlIGV2aWRlbmNlIGJ5dGVz",
            },
            {
                "portal_uuid": "att-0002",
                "ok": False,
                "error": "SOCaaS error on download file: RecordNotFound "
                         "(no record for the given UUID)",
            },
        ],
        "next": "Build Store Jobs",
    },
    {
        "name": "Build Store Jobs",
        "type": "set_variable",
        "comment": "Pairs the download envelopes with their jobs by position: one store job "
                   "per envelope that actually carries file bytes, plus the fetched uuid list "
                   "(only these get marked in the snapshot, so a failed download retries). "
                   "Anything else is counted as failed and left alone.",
        "vars": {"store_jobs": BUILD_STORE_JOBS},
        "next": "Store Files",
    },
    {
        "name": "Store Files",
        "type": "connector",
        "connector": "cyops_utilities",
        "operation": "create_file_from_string",
        "config": "",
        "comment": "Writes each downloaded file into FortiSOAR's file store, one per job, in "
                   "job order. The contents ride base64 exactly as the download returned "
                   "them. ignore_errors: a file the store refuses must not sink the rest; "
                   "its wrap fails too and the DONE summary counts it.",
        "params": {
            "contents": "{{ vars.item.b64 }}",
            "filename": "{{ vars.item.filename }}",
            "mimetype": "{{ vars.item.mime }}",
        },
        "for_each": {"item": "{{ vars.store_jobs.jobs | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "mock_result": {
            "filename": "sample-evidence.png",
            "content_length": 100748,
            "content_type": "image/png",
            "md5": "0000000000000000000000000000",
            "sha1": "0000000000000000000000000000000000000000",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        },
        "next": "Wrap Attachments",
    },
    {
        "name": "Wrap Attachments",
        "type": "connector",
        "connector": "cyops_utilities",
        "operation": "create_cyops_attachment",
        "config": "",
        "comment": "Turns each stored file into a real attachment record (the module the "
                   "alert links), one per job, in job order - filename picks the stored file "
                   "up by name. ignore_errors: a wrap that fails leaves the file in the "
                   "store unattached; the DONE summary counts it and the next run's "
                   "find-or-create is safe.",
        "params": {
            "filename": "{{ vars.item.filename }}",
            "name": "{{ vars.item.filename }}",
            "description": "SOCaaS evidence for alert {{ vars.item.alert_uuid }}",
        },
        "for_each": {"item": "{{ vars.store_jobs.jobs | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "mock_result": {
            "@id": "/api/3/attachments/00000000-0000-4000-8000-0000000000e1",
            "uuid": "00000000-0000-4000-8000-0000000000e1",
            "name": "sample-evidence.png",
        },
        "next": "Build Link Jobs",
    },
    {
        "name": "Build Link Jobs",
        "type": "set_variable",
        "comment": "Pairs the wrap results back to their alerts by position: one link job per "
                   "attachment record that was actually created.",
        "vars": {"link_jobs": BUILD_LINK_JOBS},
        "next": "Link Evidence",
    },
    {
        "name": "Link Evidence",
        "type": "update_record",
        "module": "attachments",
        "comment": "Files the SOC's evidence on the alert: one update per attachment, adding "
                   "the alert to the attachment's alerts. ignore_errors is safe: a missed "
                   "link leaves the attachment in the Attachments module (nothing is lost) "
                   "and the next run re-links it.",
        "for_each": {"item": "{{ vars.link_jobs.links | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "record": "{{ vars.item.attachment_iri }}",
        "fields": {"alerts": ["{{ vars.item.alert_iri }}"]},
        "mock_result": {
            "uuid": "00000000-0000-4000-8000-0000000000e1",
            "alerts": ["/api/3/alerts/9827cab2-8c42-45fa-b468-22d9536a00ef"],
        },
        "next": "Find Assets",
    },
    {
        "name": "Find Assets",
        "type": "find_record",
        "module": "assets",
        "comment": "One query per new asset name (deduped across the run), so an asset the "
                   "box already has is reused instead of duplicated. Keyed on name: SOCaaS "
                   "assets and endpoints both arrive as display names.",
        "limit": 1,
        "filters": [{"field": "name", "operator": "eq", "value": "{{ vars.item }}"}],
        "for_each": {"item": "{{ vars.sync_jobs.asset_names | default([], true) }}", "condition": ""},
        "next": "Asset Plan",
    },
    {
        "name": "Asset Plan",
        "type": "set_variable",
        "comment": "Name -> asset IRI for the ones the box already has; the rest become "
                   "create jobs.",
        "vars": {"asset_plan": BUILD_ASSET_PLAN},
        "next": "Create Missing Assets",
    },
    {
        "name": "Create Missing Assets",
        "type": "create_record",
        "module": "assets",
        "comment": "Creates the asset records the box does not have yet, one per missing "
                   "name, in plan order. ignore_errors: a failed create only means that "
                   "name is not linked this round; the snapshot is not advanced for it, so "
                   "the next run retries.",
        "for_each": {"item": "{{ vars.asset_plan.missing | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "fields": {"name": "{{ vars.item }}"},
        "mock_result": {
            "@id": "/api/3/assets/00000000-0000-4000-8000-0000000000a1",
            "uuid": "00000000-0000-4000-8000-0000000000a1",
            "name": "sample-asset",
        },
        "next": "Resolve Updates",
    },
    {
        "name": "Resolve Updates",
        "type": "set_variable",
        "comment": "Stitches the run's outcomes into the final per-alert write jobs: the "
                   "merged snapshot with the fetched file uuids and written asset names "
                   "added (only successful downloads and resolvable assets advance it), the "
                   "new-or-current display values for the fields (a run with no drift writes "
                   "the same value back - a no-op), and the asset-link jobs for boxes whose "
                   "alerts module has the assets relationship.",
        "vars": {"sync_updates": RESOLVE_UPDATES},
        "next": "Update Synced Alerts",
    },
    {
        "name": "Update Synced Alerts",
        "type": "update_record",
        "module": "alerts",
        "comment": "The sync's whole write, one update per drifted alert: the advanced "
                   "snapshot, the drifted (or current) name and severity, the description "
                   "with the new indicator line, and the status (Closed when the portal "
                   "closed the alert - the portal owns the escalation lifecycle; Open "
                   "otherwise, which is a no-op on the open alerts this playbook walks). "
                   "ignore_errors: a failed write means the snapshot did not advance, so "
                   "the next run re-attempts the same delta instead of losing it - the "
                   "same at-least-once rule every other step here follows.",
        "for_each": {"item": "{{ vars.sync_updates.updates | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "record": "{{ vars.item.alert_iri }}",
        "fields": {
            "sourcedata": "{{ vars.item.sourcedata }}",
            "name": "{{ vars.item.name }}",
            "severity": "{{ 'Severity' | picklist(vars.item.severity) }}",
            "description": "{{ vars.item.description }}",
            "status": "{{ 'AlertStatus' | picklist(vars.item.status) }}",
        },
        "mock_result": {
            "uuid": "9827cab2-8c42-45fa-b468-22d9536a00ef",
            "sourcedata": "{}",
        },
        "next": "Link Assets to Alerts",
    },
    {
        "name": "Link Assets to Alerts",
        "type": "update_record",
        "module": "alerts",
        "comment": "Links the new asset records on boxes whose alerts module has the assets "
                   "relationship (Resolve Updates only builds jobs for those). ignore_errors "
                   "is safe: the asset records exist either way, and a box without the field "
                   "never produces a job here.",
        "for_each": {"item": "{{ vars.sync_updates.asset_links | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "record": "{{ vars.item.alert_iri }}",
        "fields": {"assets": "{{ vars.item.iris }}"},
        "mock_result": {
            "uuid": "9827cab2-8c42-45fa-b468-22d9536a00ef",
            "assets": ["/api/3/assets/00000000-0000-4000-8000-0000000000a1"],
        },
        "next": "Push to Portal",
    },
    {
        "name": "Push to Portal",
        "type": "connector",
        "connector": "fortinet-socaas",
        "operation": "create_comment",
        "config": "",
        "comment": "The outbound half: analyst comments written in FortiSOAR reach the "
                   "Fortinet SOC team, each led by the \"From FortiSOAR\" attribution so the "
                   "pull side never mirrors them back (loop prevention, side 1 again; the "
                   "portal has no comment tags, so the attribution rides in the text). "
                   "ignore_errors is safe for the same reason the mirror loop's is: an "
                   "unpushed comment is not on the portal thread, so the next run's content "
                   "match re-attempts it. The connector throttles POSTs to SOCaaS's "
                   "5-per-minute cap; a backlog longer than the cap finishes over "
                   "consecutive runs.",
        "params": {
            "module": "alerts",
            "uuid": "{{ vars.item.portal_uuid }}",
            "content": "{{ vars.item.content }}",
        },
        "for_each": {"item": "{{ vars.sync_jobs.pushes | default([], true) }}", "condition": ""},
        "ignore_errors": True,
        "mock_result": {
            "content": "From FortiSOAR · comment from the SOCaaS portal",
            "tag": "",
            "create_user": "APIuser(93f11d7d-fef2-48ad-98d5-2917833a9133)",
            "modify_user": "APIuser(93f11d7d-fef2-48ad-98d5-2917833a9133)",
            "created_date": "2026-03-06T19:44:39.731200048Z",
            "modified_date": "2026-03-06T19:44:39.731200145Z",
        },
        "next": "DONE",
    },
    {
        "name": "DONE",
        "type": "set_variable",
        "comment": "Terminal step. The counts are the run's receipt: what was checked, what "
                   "moved in each direction, and what was skipped or deferred.",
        "vars": {
            "sync_summary": (
                "{{ vars.sync_jobs.alerts | default(0, true) }} SOCaaS alert(s) fetched, "
                "{{ vars.sync_jobs.opens | default(0, true) }} in the open scope; "
                "{{ vars.sync_jobs.pulls | default([], true) | length }} comment(s)/note(s) mirrored into FortiSOAR; "
                "{{ vars.sync_jobs.pushes | default([], true) | length }} comment(s) pushed to the portal; "
                "{{ vars.sync_updates.updates | default([], true) | length }} alert(s) updated; "
                "{{ vars.sync_jobs.updates | default([], true) | selectattr('close') | list | length }} alert(s) closed from the portal; "
                "{{ vars.store_jobs.jobs | default([], true) | length }} evidence file(s) filed "
                "({{ vars.sync_jobs.deferred_files | default(0, true) }} deferred to the next run, "
                "{{ vars.store_jobs.failed | default([], true) | length }} download(s) failed this run: "
                "{{ vars.store_jobs.failed | default([], true) | join(', ') }}; "
                "{{ vars.sync_jobs.dead_files | default([], true) | length }} file(s) no longer retried after "
                "{{ vars.max_file_attempts | default(3, true) }} failed attempt(s): "
                "{{ vars.sync_jobs.dead_files | default([], true) | join(', ') }}); "
                "{{ vars.sync_jobs.asset_names | default([], true) | length }} asset record(s) found-or-created, "
                "{{ vars.sync_updates.asset_links | default([], true) | length }} alert(s) linked to assets; "
                "{{ vars.sync_jobs.skipped | default([], true) | length }} alert(s) skipped (unreadable local comment shape)."
            ),
        },
    },
]

SYNC_DESCRIPTION = (
    "The scheduled half of ingestion: keeps every OPEN SOCaaS alert current between "
    "analyst actions. Portal comments land on the alert, analyst comments reach the "
    "portal (attribution-marked, so the feed never echoes its own writes), the portal "
    "closing an alert closes it here, severity and name drift update the record, new "
    "indicators are appended to the description for the platform's indicator extraction "
    "to pick up, new portal attachments are downloaded and filed (capped per run), and "
    "SOCaaS assets become asset records linked to the alert when the schema allows. "
    "Everything dedups off the alert's sourcedata snapshot, so a re-run is a no-op "
    "until the portal moves. Point a schedule at it (hourly is the documented interval)."
)


def build_spec(version: str) -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label=LABEL,
        module="alerts",
        source_id_field="uuid",
        records_path="",
        name_template=NAME_TEMPLATE,
        description_template=DESCRIPTION_TEMPLATE,
        severity_field="severity",
        severity_map=SEVERITY_MAP,
        default_severity="Medium",
        status_expr=STATUS_EXPR,
        default_status="Open",
        sample_record=SAMPLE_ALERT,
        backfill_days=30,
        max_items=1000,
        lag_seconds=300,
        version=version,
        # pinned, not version-derived: the Data Ingestion wizard binds its
        # source to this collection NAME - renaming it on a connector bump
        # would orphan the box's wizard metadata and spawn a second source
        # on the next import. The version in the name is the one the source
        # was born with, not the connector's current version.
        collection=INGESTION_COLLECTION_NAME,
        fetch_connector=CONNECTOR,
        fetch_operation="get_alert_list",
        fetch_params={
            "created_date_from": "{{ vars.window_from }}",
            "created_date_to": "{{ vars.curr_timestamp }}",
            "client_uuid": "{{ vars.client_uuid | default('', true) }}",
        },
        fetch_start_fields=FETCH_START_FIELDS,
        fetch_description=FETCH_DESCRIPTION,
        fetch_comment=FETCH_COMMENT,
        enrichment_steps=ENRICHMENT_STEPS,
        enrichment_description=ENRICHMENT_DESCRIPTION,
        sync_steps=SYNC_STEPS,
        sync_description=SYNC_DESCRIPTION,
    )


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    version = json.loads(INFO.read_text())["version"]
    doc = ingestion_template(build_spec(version))
    header = (
        f"# Data ingestion playbooks for {LABEL} ({CONNECTOR}).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template\n"
        "# (fetch_connector / fetch_operation / fetch_params / fetch_start_fields on the spec;\n"
        "# no post-processing). Fetch is the connector's get_alert_list operation, windowed on\n"
        "# created_date; Create Record upserts alerts on sourceId (the SOCaaS alert UUID).\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
