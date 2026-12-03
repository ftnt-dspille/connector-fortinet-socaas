"""Pydantic models for the Fortinet FortiGuard SOCaaS connector.

One (input, output) pair per operation:

* Input models are what ``validate_input`` checks before any network call;
  the connector turns a ValidationError into a ConnectorError naming the
  field. Dates must be RFC3339 (the SOCaaS API's format), enums mirror the
  API's own lists, and UUID-shaped parameters are pattern-checked.
* Output models are the contract the connector returns (and what playbook
  mock_result must match). Extra keys are allowed so a field SOCaaS adds
  later does not break a playbook.
"""
from __future__ import annotations

import json
import re
from typing import Any, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, TypeAdapter

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:?\d{2})$")


def _nonempty(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{0} must be a non-empty string".format(name))
    return value.strip()


def _uuid(value, name):
    value = _nonempty(value, name)
    if not UUID_RE.match(value):
        raise ValueError("{0} must be a UUID".format(name))
    return value


def _rfc3339(value, name):
    value = _nonempty(value, name)
    if not RFC3339_RE.match(value):
        raise ValueError("{0} must be an RFC3339 timestamp, for example 2026-01-01T00:00:00Z".format(name))
    return value


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


# -- inputs --------------------------------------------------------------------

class NoIn(_In):
    """Operations that take no parameters."""


class ClientScopeIn(_In):
    """Alert/service-request/report lists: the optional MSSP client scope."""
    client_uuid: Optional[str] = None

    @field_validator("client_uuid")
    @classmethod
    def _cu(cls, v):
        return _uuid(v, "client_uuid") if v else v


class AlertListIn(ClientScopeIn):
    alert_id: Optional[int] = Field(default=None, ge=1)
    created_date_from: Optional[str] = None
    created_date_to: Optional[str] = None

    @field_validator("created_date_from")
    @classmethod
    def _from(cls, v):
        return _rfc3339(v, "created_date_from") if v else v

    @field_validator("created_date_to")
    @classmethod
    def _to(cls, v):
        return _rfc3339(v, "created_date_to") if v else v


class AlertUuidIn(_In):
    alert_uuid: str

    @field_validator("alert_uuid")
    @classmethod
    def _au(cls, v):
        return _uuid(v, "alert_uuid")


class AlertStatusUpdateIn(AlertUuidIn):
    status: Literal[
        "inprogress", "confirmed", "closed(duplicate)", "closed(falsepositive)",
        "closed(riskaccepted)", "closed(resolved)",
    ]
    closure_notes: Optional[str] = None


class CommentModuleIn(_In):
    module: Literal["alerts", "service_request"]
    uuid: str

    @field_validator("uuid")
    @classmethod
    def _u(cls, v):
        return _uuid(v, "uuid")


class CommentCreateIn(CommentModuleIn):
    content: str
    tag: Optional[str] = ""

    @field_validator("content")
    @classmethod
    def _c(cls, v):
        return _nonempty(v, "content")


class FileDownloadIn(_In):
    module: Literal["attachment", "report"]
    file_portal_uuid: str

    @field_validator("file_portal_uuid")
    @classmethod
    def _fpu(cls, v):
        return _nonempty(v, "file_portal_uuid")


class SRUuidIn(_In):
    uuid: str

    @field_validator("uuid")
    @classmethod
    def _u(cls, v):
        return _uuid(v, "uuid")


class AttachmentFileIn(_In):
    filename: str
    content_type: str
    file_content: str

    @field_validator("filename")
    @classmethod
    def _fn(cls, v):
        return _nonempty(v, "filename")

    @field_validator("content_type")
    @classmethod
    def _ct(cls, v):
        return _nonempty(v, "content_type")

    @field_validator("file_content")
    @classmethod
    def _fc(cls, v):
        return _nonempty(v, "file_content")


class ServiceRequestCreateIn(_In):
    title: str
    type: Literal[
        "devicedecommissioning", "escalationmatrixupdate", "newmonitoringrequest",
        "newreportrequest", "portalaccess", "servicedecommissioning", "serviceenquiry",
        "technicalassitance", "whitelistrequest", "others",
    ]
    notification: str
    notes: Optional[str] = None
    client_name: Optional[str] = None
    attachment_files: Optional[Any] = None

    @field_validator("title")
    @classmethod
    def _t(cls, v):
        return _nonempty(v, "title")

    @field_validator("notification")
    @classmethod
    def _n(cls, v):
        value = _nonempty(v, "notification")
        if "@" not in value:
            raise ValueError("notification must be an email address")
        return value

    @field_validator("attachment_files")
    @classmethod
    def _atts(cls, v):
        if v is None:
            return v
        if isinstance(v, str):
            try:
                v = json.loads(v)
            except ValueError as err:
                raise ValueError("attachment_files must be a JSON list") from err
        if not isinstance(v, list):
            raise ValueError("attachment_files must be a list of file objects")
        return TypeAdapter(list[AttachmentFileIn]).validate_python(v)


class OnboardingRequestIn(_In):
    payload: Any

    @field_validator("payload")
    @classmethod
    def _p(cls, v):
        if isinstance(v, str):
            try:
                v = json.loads(v)
            except ValueError as err:
                raise ValueError("payload must be a JSON object or a JSON string") from err
        if not isinstance(v, dict):
            raise ValueError("payload must be a JSON object")
        if not v.get("client_name"):
            raise ValueError("payload.client_name is required")
        return v


# -- outputs -------------------------------------------------------------------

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
    upload_date: Optional[str] = None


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
    """One SOC report in the report list (keys as the live API returns them)."""
    category: Optional[str] = None
    client_uuid: Optional[str] = None
    client_name: Optional[str] = None
    file: Optional[FileRef] = None


class Client(_Out):
    """One MSSP client in the client list (keys as SOCaaS returns them)."""
    client_uuid: Optional[str] = None
    client_name: Optional[str] = None
    modify_date: Optional[str] = None


class Ack(_Out):
    """A write the API acknowledges without a payload (update status)."""
    uuid: Optional[str] = None
    status: Optional[str] = None


class OnboardingInfo(_Out):
    """The pre-onboarding information (collections vary by account)."""
    country_soc_faz: List[Any] = []
    collector: List[Any] = []
    existing_contact: List[Any] = []


# -- the per-operation pairs ----------------------------------------------------

# Per operation: (input model, output model). Output is what the connector returns (and what
# playbook mock_result must match). Input is what validate_input checks before the call.
OPERATION_MODELS: dict = {
    "get_alert_list": (AlertListIn, AlertResponse),
    "get_alert_details": (AlertUuidIn, AlertDetail),
    "update_alert_status": (AlertStatusUpdateIn, Ack),
    "get_comment_list": (CommentModuleIn, Comment),
    "create_comment": (CommentCreateIn, Comment),
    "download_file": (FileDownloadIn, FileDownload),
    "get_service_request_list": (ClientScopeIn, ServiceRequest),
    "create_service_request": (ServiceRequestCreateIn, ServiceRequest),
    "get_service_request_details": (SRUuidIn, ServiceRequest),
    "get_report_list": (ClientScopeIn, ReportEntry),
    "get_client_list": (NoIn, Client),
    "get_onboarding_info": (NoIn, OnboardingInfo),
    "create_onboarding_request": (OnboardingRequestIn, Ack),
}


def validate(operation: str, data: Any):
    """Validate an output against its operation's output model.

    List outputs validate item-wise; a single-object output validates as is;
    an empty or unit output is accepted as is. Raises pydantic.ValidationError.
    """
    _, model = OPERATION_MODELS[operation]
    if isinstance(data, list):
        return [model.model_validate(item) for item in data]
    if isinstance(data, dict) and data:
        return model.model_validate(data)
    return data


def validate_input(operation: str, params: dict) -> dict:
    """Validate the parameters of an operation before any network call.

    Raises pydantic.ValidationError (the connector turns it into a
    ConnectorError naming the field).
    """
    model, _ = OPERATION_MODELS[operation]
    return model.model_validate(params or {}).model_dump()
