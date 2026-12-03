"""Pydantic models for the Fortinet FortiGuard SOCaaS connector's outputs.

Used by tests (offline fakes and live captures must validate) and by playbook
mock_result checks. The connector itself returns plain dicts; these models are
the contract. Extra keys are allowed so a field SOCaaS adds later does not
break a playbook.
"""
from __future__ import annotations

from typing import Any, List, Optional

from pydantic import BaseModel, ConfigDict


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class AlertResponse(_Out):
    """An item of the alert list (the SOCaaS Portal API AlertResponse)."""
    uuid: Optional[str] = None
    id: Optional[int] = None
    name: Optional[str] = None
    severity: Optional[str] = None
    type: Optional[str] = None
    status: Optional[str] = None
    sla: Optional[str] = None
    description: Optional[str] = None
    closure_notes: Optional[str] = None
    analysis_recommendation: Optional[str] = None
    escalation_path: Optional[str] = None
    affected_endpoint: Optional[str] = None
    client_uuid: Optional[str] = None
    client_name: Optional[str] = None
    fc_account_id: Optional[int] = None
    fc_client_name: Optional[str] = None
    created_date: Optional[str] = None
    modified_date: Optional[str] = None
    self_fc_account_id: Optional[int] = None
    mssp_fc_account_id: Optional[int] = None


class FileRef(_Out):
    """A file reference as SOCaaS embeds it in attachments and reports."""
    portal_uuid: Optional[str] = None
    fsr_uuid: Optional[str] = None
    content_type: Optional[str] = None
    filename: Optional[str] = None
    size: Optional[int] = None


class RelatedAttachment(_Out):
    portal_uuid: Optional[str] = None
    created_date: Optional[str] = None
    file: Optional[FileRef] = None


class AlertDetail(_Out):
    """The alert details response, with its correlation collections."""
    uuid: Optional[str] = None
    id: Optional[int] = None
    name: Optional[str] = None
    severity: Optional[str] = None
    type: Optional[str] = None
    status: Optional[str] = None
    sla: Optional[str] = None
    description: Optional[str] = None
    closure_notes: Optional[str] = None
    analysis_recommendation: Optional[str] = None
    escalation_path: Optional[str] = None
    affected_endpoint: Optional[str] = None
    client_uuid: Optional[str] = None
    client_name: Optional[str] = None
    created_date: Optional[str] = None
    modified_date: Optional[str] = None
    detected_date: Optional[str] = None
    escalation_date: Optional[str] = None
    events: List[Any] = []
    indicators: List[Any] = []
    assets: List[Any] = []
    endpoints: List[Any] = []
    event_users: List[Any] = []
    forensic_analysis: List[Any] = []
    attachments: List[RelatedAttachment] = []
    alerts: List[Any] = []


class Comment(_Out):
    content: Optional[str] = None
    tag: Optional[str] = None
    create_user: Optional[str] = None
    modify_user: Optional[str] = None
    created_date: Optional[str] = None
    modified_date: Optional[str] = None


class FileDownload(_Out):
    filename: Optional[str] = None
    content_type: Optional[str] = None
    file_content: Optional[str] = None


class ServiceRequest(_Out):
    uuid: Optional[str] = None
    id: Optional[int] = None
    portal_uuid: Optional[str] = None
    fsr_uuid: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    notification: Optional[str] = None
    status: Optional[str] = None
    type: Optional[str] = None
    closure_notes: Optional[str] = None
    complete_date: Optional[str] = None
    created_date: Optional[str] = None
    modified_date: Optional[str] = None
    client_uuid: Optional[str] = None
    client_name: Optional[str] = None


class ReportEntry(_Out):
    """One SOC report in the report list (fields per the ReportResponse)."""
    uuid: Optional[str] = None
    name: Optional[str] = None
    created_date: Optional[str] = None
    file: Optional[FileRef] = None


class Client(_Out):
    """One MSSP client in the client list."""
    uuid: Optional[str] = None
    name: Optional[str] = None


# One output model per operation, for the contract tests.
OPERATION_MODELS = {
    "get_alert_list": AlertResponse,
    "get_alert_details": AlertDetail,
    "update_alert_status": _Out,
    "get_comment_list": Comment,
    "create_comment": Comment,
    "download_file": FileDownload,
    "get_service_request_list": ServiceRequest,
    "create_service_request": ServiceRequest,
    "get_service_request_details": ServiceRequest,
    "get_report_list": ReportEntry,
    "get_client_list": Client,
    "get_onboarding_info": _Out,
    "create_onboarding_request": _Out,
}


def validate(operation: str, output):
    """Validate one operation's output against its model.

    List outputs validate item-wise; a single-object output validates as is;
    an empty or unit output (update status, onboarding) is accepted as is.
    """
    model = OPERATION_MODELS.get(operation)
    if model is None:
        raise ValueError("no output model for operation {0}".format(operation))
    if isinstance(output, list):
        return [model.model_validate(item) for item in output]
    if isinstance(output, dict) and output:
        return model.model_validate(output)
    return output
