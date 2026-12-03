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
* Create Record upserts on sourceId, the SOCaaS alert UUID, so a re-read of a window never
  duplicates.
* severity, status, name and description map from the alert; state is create-only, so local
  triage state is never reset.
* SOCaaS windows on the alert CREATION date, which never changes: a status change on the SOCaaS
  side does not re-enter the window. Ingestion is therefore create-only by design; the connector
  operations (Get Alert Details, Update Alert Status, Get Comment List) carry the rest of the
  alert's life back on demand. Keep this in mind before building an in-place-update proof
  around the window (see the fsr-data-ingestion skill, truth 6).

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

DESCRIPTION_TEMPLATE = (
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
        backfill_days=7,
        max_items=1000,
        lag_seconds=300,
        version=version,
        collection=f"Sample - {LABEL} Ingestion - {version}",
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
