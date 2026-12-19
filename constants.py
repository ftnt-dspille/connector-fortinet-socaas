"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

# SOCaaS Portal API v1 (FortiAPI, Cloud Platforms > SOCaaS).
#
# Auth is the FortiCloud IAM flow: an API user created in FortiCloud (Services >
# IAM, permission profile including SOCaaS) requests an OAuth token from the
# FortiCloud authentication service, then sends it as a Bearer header on every
# call. The SOCaaS service id in the credentials ZIP is "socaas"; it travels as
# the OAuth client_id.

# FortiCloud OAuth token endpoint (same service the FortiFlex connector uses).
FC_AUTH_TOKEN_URL = "https://customerapiauth.fortinet.com/api/v1/oauth/token/"

# Default SOCaaS API base. Configurable so a lab or proxy deployment can point
# the connector elsewhere; the resource base below is fixed by the API.
DEFAULT_API_SERVER = "https://socaas.mss.fortinet.com"
RESOURCE_BASE = "/socaasAPI/v1/"

# Endpoints (relative to RESOURCE_BASE).
ENDPOINTS = {
    "alert_list": "/alert",
    "alert_list_for_client": "/alert/client/{client_uuid}",
    "alert_details": "/alert/{alert_uuid}",
    "alert_update": "/alert/{alert_uuid}",
    "comment_list": "/comment",
    "comment_create": "/comment",
    "file_download": "/file",
    "service_request_list": "/service-request",
    "service_request_create": "/service-request",
    "service_request_details": "/service-request/{uuid}",
    "service_request_list_for_client": "/service-request/client/{client_uuid}",
    "report_list": "/report",
    "report_list_for_client": "/report/client/{client_uuid}",
    "client_list": "/client",
    "onboarding_info": "/mssp-onboarding-info",
    "onboarding_create": "/mssp-customer-onboarding",
}

# Alert status values accepted by Update Alert Status. The API rejects any
# other value with InvalidRequest (error code 14); statuses like "new" or
# "investigating" are managed by the SOCaaS team, not by API clients.
ALERT_UPDATE_STATUSES = [
    "inprogress",
    "confirmed",
    "closed(duplicate)",
    "closed(falsepositive)",
    "closed(riskaccepted)",
    "closed(resolved)",
]

# The module parameter names the object a comment or file attaches to. The
# example queries on the FortiAPI page use "alerts" for alert comments and
# "service_request" for service request comments.
COMMENT_MODULES = ["alerts", "service_request"]
FILE_MODULES = ["attachment", "report"]

# Service request types (Update/Create Service Request). The list endpoint
# reports human display names ("Whitelist Request"); creation wants the
# lowercase ids below.
SERVICE_REQUEST_TYPES = [
    "devicedecommissioning",
    "escalationmatrixupdate",
    "newmonitoringrequest",
    "newreportrequest",
    "portalaccess",
    "servicedecommissioning",
    "serviceenquiry",
    "technicalassitance",
    "whitelistrequest",
    "others",
]

# SOCaaS reports status 0 on success and puts failures into result.errorArr as
# objects carrying a code and a name; the FNDN error-code page maps the names:
ERROR_NAMES = {
    2002: "AuthorizationError (no auth header or header format issue)",
    1000: "DependentAPIServiceIssue (wrong or expired token)",
    3: "NoAccess (the API user lacks the SOCaaS permission in the IAM portal)",
    2001: "UnqualifiedUser (not-onboarded user cannot get data)",
    2004: "UnSatisfiedPermission (read-only user tried to add or update)",
    1005: "RecordNotFound (no record for the given UUID)",
    14: "InvalidRequest (for example, changing the status of a closed alert)",
    500: "Maximum API Query Limit Reached (rate limit; see the Limits section)",
}

# Published rate limits per source IP (FortiAPI SOCaaS Introduction page):
#   100 GET/minute, 1000 GET/hour, 5 POST/minute, 60 POST/hour.
RATE_LIMIT_GETS_PER_MINUTE = 100
RATE_LIMIT_POSTS_PER_MINUTE = 5

# Alert records for ingestion (get_alert_records): per fetched alert the op reads the detail and
# the comment thread. Paced below the GET limit (80 of the 100 per minute, the rest is headroom for
# the other playbooks on the same source IP) and capped per run, so a backfill never trips the
# limit and a long window degrades the alerts past the cap to list-level records instead of failing.
ALERT_RECORD_ENRICH_LIMIT = 150
ALERT_RECORD_GETS_PER_MINUTE = 80

# get_sync_data (the Sync playbook's one-call read of many alerts): stop reading after this many
# seconds and report the rest as not_read, so one call stays well inside the agent execution timeout.
SYNC_DATA_TIME_BUDGET = 240

# OAuth token lifetime as the IAM guide documents it (the example queries show
# a longer value; the connector always honors the expires_in it receives).
DEFAULT_TOKEN_TTL_SECONDS = 3660
