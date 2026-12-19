"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

import json
import time

import requests
from connectors.core.connector import get_logger, ConnectorError

from .constants import (ENDPOINTS, RESOURCE_BASE, ERROR_NAMES,
                        COMMENT_MODULES, FILE_MODULES, SERVICE_REQUEST_TYPES,
                        ALERT_UPDATE_STATUSES, RATE_LIMIT_POSTS_PER_MINUTE,
                        ALERT_RECORD_ENRICH_LIMIT, ALERT_RECORD_GETS_PER_MINUTE,
                        SYNC_DATA_TIME_BUDGET)
from .socaas_alerts import GetPacer, prepare_alert
from .socaas_api_auth import SOCAAS

logger = get_logger('fortinet-socaas')

HTTP_ERRORS = {
    400: 'Bad Request',
    401: 'Unauthorized',
    403: 'Forbidden',
    404: 'Not Found',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    502: 'Gateway Error',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
}


def make_api_call(endpoint, method, connector_info, config, params=None, body=None,
                  expected_status=(200, 201, 204)):
    """One authenticated SOCaaS call.

    The endpoint is relative to the resource base. The bearer token comes from
    the FortiCloud IAM flow (validate_token refreshes and persists it). SOCaaS
    answers application errors inside an HTTP 200 envelope
    (result.status / result.errorArr); unwrap_result turns those into
    ConnectorError so playbooks see one error surface.
    """
    try:
        co = SOCAAS(config)
        url = co.host + RESOURCE_BASE + endpoint.lstrip("/")
        token = co.validate_token(config, connector_info)
        headers = {
            'Content-Type': 'application/json',
            'Authorization': token,
        }
        logger.debug("SOCaaS {0} {1}".format(method, url))
        response = requests.request(
            method, url, headers=headers, verify=co.verify_ssl,
            params=params, data=json.dumps(body) if body is not None else None,
            timeout=120,
        )
        if response.status_code in expected_status:
            if response.text:
                try:
                    return response.json()
                except ValueError:
                    return response.text
            return {}
        raise ConnectorError(_http_error_message(response))
    except requests.exceptions.SSLError:
        raise ConnectorError('SSL certificate validation failed')
    except requests.exceptions.ConnectTimeout:
        raise ConnectorError('The request timed out while trying to connect to the server')
    except requests.exceptions.ReadTimeout:
        raise ConnectorError('The server did not send any data in the allotted amount of time')
    except requests.exceptions.ConnectionError:
        raise ConnectorError('Invalid endpoint or credentials')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def _http_error_message(response):
    """Human-readable failure text. A rate-limited call answers HTTP 500 with
    an HTML page (FNDN error codes: Maximum API Query Limit Reached)."""
    if response.status_code == 500 and 'text/html' in (response.headers.get('Content-Type') or ''):
        return ('SOCaaS rejected the call: the API rate limit was reached '
                '(limits per source IP: 100 GET/minute, 1000 GET/hour, '
                '{0} POST/minute, 60 POST/hour). Slow the schedule down and retry.'
                .format(RATE_LIMIT_POSTS_PER_MINUTE))
    detail = response.text[:500] if response.text else ''
    return 'Response {0}: {1} {2}'.format(
        response.status_code, HTTP_ERRORS.get(response.status_code, ''), detail)


def unwrap_result(response, context=""):
    """SOCaaS success envelope: {"result": {"status": 0, "errorArr": [], "data": ...}}.

    status 0 is success; anything else carries a named error in errorArr (see
    the FNDN SOCaaS error-codes page). Returns the envelope's data member when
    present, else the whole result (callers that need errorArr read the dict).
    """
    if not isinstance(response, dict) or 'result' not in response:
        return response
    result = response.get('result') or {}
    status = result.get('status', 0)
    errors = result.get('errorArr') or []
    if status != 0 or errors:
        names = []
        for err in errors:
            if isinstance(err, dict):
                code = err.get('code', '')
                name = err.get('name') or err.get('error') or ''
                known = ERROR_NAMES.get(code)
                names.append('{0} {1}'.format(name, '({0})'.format(known) if known else ''))
            else:
                names.append(str(err))
        raise ConnectorError('SOCaaS error{0}: {1}'.format(
            ' on {0}'.format(context) if context else '', '; '.join(n for n in names if n) or 'unknown error'))
    return result.get('data') if 'data' in result else result


def build_wrapped_body(data):
    """SOCaaS write endpoints take the payload wrapped as {"param": {"data": ...}}
    (see the example queries on the FortiAPI page)."""
    return {"param": {"data": data}}


def _clean(value):
    return {k: v for k, v in value.items() if v is not None and v != ''}


def _iso_or_none(value):
    """Pass through a caller-supplied RFC3339 timestamp untouched."""
    return value if value else None


# -- alerts --------------------------------------------------------------------

def get_alert_list(config, params, connector_info):
    """Retrieve SOC alerts with their correlations. created_date_from and
    created_date_to are RFC3339 timestamps that window the list on the alert's
    creation date; client_uuid switches an MSSP account to one client's view."""
    try:
        client_uuid = params.get('client_uuid')
        query = _clean({
            'alert_id': params.get('alert_id'),
            'created_date_from': _iso_or_none(params.get('created_date_from')),
            'created_date_to': _iso_or_none(params.get('created_date_to')),
        })
        if client_uuid:
            endpoint = ENDPOINTS['alert_list_for_client'].format(client_uuid=client_uuid)
        else:
            endpoint = ENDPOINTS['alert_list']
        response = make_api_call(endpoint, 'GET', connector_info, config, params=query)
        return unwrap_result(response, 'get alert list')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def get_alert_details(config, params, connector_info):
    """Retrieve one alert by its UUID, with the correlated events, indicators,
    assets, endpoints, forensic analysis and attachments."""
    try:
        alert_uuid = params.get('alert_uuid')
        if not alert_uuid:
            raise ConnectorError('alert_uuid is required')
        response = make_api_call(
            ENDPOINTS['alert_details'].format(alert_uuid=alert_uuid),
            'GET', connector_info, config)
        return unwrap_result(response, 'get alert details')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def _rate_limited(err):
    text = str(err).lower()
    return 'rate limit' in text or 'query limit' in text


def get_alert_records(config, params, connector_info):
    """The alerts the Data Ingestion window writes, FortiSOAR-ready.

    One list call for the window (created_date_from/created_date_to, the optional client scope),
    then for each alert up to enrich_limit: the alert detail and its comment thread, paced under
    the GET limit. Every record comes back with the FortiSOAR field values prepared (description
    card, status, type, closure, device and host fields); the ingestion's Create Record maps them
    one to one. An alert past the cap, or one whose detail call fails, is still returned from its
    list values (enriched=false), so the window never fails on a portal hiccup. A rate-limit
    answer stops the enrichment for the rest of the run and is reported in rate_limited.
    """
    try:
        window = {
            'created_date_from': params.get('created_date_from'),
            'created_date_to': params.get('created_date_to'),
            'client_uuid': params.get('client_uuid'),
        }
        alerts = get_alert_list(config, window, connector_info)
        if not isinstance(alerts, list):
            alerts = []
        limit = params.get('enrich_limit')
        limit = ALERT_RECORD_ENRICH_LIMIT if limit in (None, '') else int(limit)
        pacer = GetPacer(ALERT_RECORD_GETS_PER_MINUTE)
        records, enriched, degraded, stopped = [], 0, 0, False
        for index, raw in enumerate(alerts):
            detail = comments = None
            alert_uuid = raw.get('uuid') if isinstance(raw, dict) else None
            if alert_uuid and not stopped and index < limit:
                try:
                    pacer.wait()
                    detail = get_alert_details(config, {'alert_uuid': alert_uuid}, connector_info)
                    pacer.wait()
                    comments = get_comment_list(config, {'module': 'alerts', 'uuid': alert_uuid}, connector_info)
                    enriched += 1
                except ConnectorError as err:
                    degraded += 1
                    detail = comments = None
                    if _rate_limited(err):
                        stopped = True
                    logger.warning('get_alert_records: alert detail not read ({0})'.format(
                        'rate limited' if stopped else 'call failed'))
            records.append(prepare_alert(raw, detail, comments))
        return {'alerts': records, 'count': len(records), 'enriched': enriched,
                'degraded': degraded, 'rate_limited': stopped}
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def get_sync_data(config, params, connector_info):
    """Read the detail and the comment thread of many alerts in ONE call.

    The Sync playbook used to loop get_alert_details and get_comment_list once per alert, which on a
    busy tenant meant hundreds of agent round trips per run. This reads them all inside one agent
    call, paced under the SOCaaS GET limit and stopped at time_budget seconds. Per-alert failures do
    not fail the call: the alert is listed in failed_threads / failed_details (a missing portal alert
    is the usual cause) and alerts not reached before the budget ended are listed in not_read. thread_read lists the alerts
    whose thread was read in full: the caller must act only on those and skip every other alert,
    never pushing its local comments against a thread that was not read.
    """
    try:
        uuids = params.get('alert_uuids')
        if isinstance(uuids, str):
            uuids = [u.strip() for u in uuids.replace('\n', ',').split(',')]
        uuids = [u for u in (uuids or []) if u]
        if not uuids:
            raise ConnectorError('alert_uuids is required')
        per_minute = params.get('gets_per_minute')
        per_minute = ALERT_RECORD_GETS_PER_MINUTE if per_minute in (None, '') else max(1, int(per_minute))
        budget = params.get('time_budget')
        budget = SYNC_DATA_TIME_BUDGET if budget in (None, '') else int(budget)
        pacer = GetPacer(per_minute)
        started = time.monotonic()
        threads, details, thread_read, failed_threads, failed_details, not_read = [], [], [], [], [], []
        stopped = False
        for index, alert_uuid in enumerate(uuids):
            if stopped or time.monotonic() - started > budget:
                not_read.append(alert_uuid)
                continue
            pacer.wait()
            try:
                thread = get_comment_list(config, {'module': 'alerts', 'uuid': alert_uuid}, connector_info)
                threads.extend(item for item in (thread or []) if isinstance(item, dict))
                thread_read.append(alert_uuid)
            except ConnectorError as err:
                if _rate_limited(err):
                    stopped = True
                    not_read.append(alert_uuid)
                    continue
                failed_threads.append(alert_uuid)
            pacer.wait()
            try:
                detail = get_alert_details(config, {'alert_uuid': alert_uuid}, connector_info)
                if isinstance(detail, dict):
                    details.append(detail)
                else:
                    failed_details.append(alert_uuid)
            except ConnectorError as err:
                failed_details.append(alert_uuid)
                if _rate_limited(err):
                    stopped = True
        return {'threads': threads, 'details': details,
                'thread_read': thread_read,
                'failed_threads': failed_threads, 'failed_details': failed_details,
                'not_read': not_read, 'requested': len(uuids),
                'rate_limited': stopped, 'seconds': round(time.monotonic() - started, 1)}
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def update_alert_status(config, params, connector_info):
    """Update an alert's status (and optionally its closure notes). The API
    only accepts the SOCaaS closure workflow statuses; alerts the SOCaaS team
    still owns cannot be moved out of closed states (InvalidRequest)."""
    try:
        alert_uuid = params.get('alert_uuid')
        status = params.get('status')
        if not alert_uuid:
            raise ConnectorError('alert_uuid is required')
        if status not in ALERT_UPDATE_STATUSES:
            raise ConnectorError('status must be one of: {0}'.format(', '.join(ALERT_UPDATE_STATUSES)))
        body = _clean({'status': status, 'closure_notes': params.get('closure_notes')})
        response = make_api_call(
            ENDPOINTS['alert_update'].format(alert_uuid=alert_uuid),
            'POST', connector_info, config, body=build_wrapped_body(body))
        return unwrap_result(response, 'update alert status')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


# -- comments ------------------------------------------------------------------

def get_comment_list(config, params, connector_info):
    """Retrieve the comments on one alert (module 'alerts') or one service
    request (module 'service_request'), identified by its UUID."""
    try:
        module = params.get('module')
        uuid = params.get('uuid')
        if module not in COMMENT_MODULES:
            raise ConnectorError('module must be one of: {0}'.format(', '.join(COMMENT_MODULES)))
        if not uuid:
            raise ConnectorError('uuid is required')
        response = make_api_call(
            ENDPOINTS['comment_list'], 'GET', connector_info, config,
            params={'module': module, 'uuid': uuid})
        thread = unwrap_result(response, 'get comment list')
        # Stamp the alert on every comment: the playbooks that loop this call
        # over many alerts get the results back in no guaranteed order and
        # match them to their alert by this id.
        if isinstance(thread, list):
            for item in thread:
                if isinstance(item, dict):
                    item.setdefault('alert_uuid', uuid)
        return thread
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def create_comment(config, params, connector_info):
    """Create a comment on an alert or a service request. The related member
    carries the same module value the comment list filters on."""
    try:
        module = params.get('module')
        uuid = params.get('uuid')
        content = params.get('content')
        if module not in COMMENT_MODULES:
            raise ConnectorError('module must be one of: {0}'.format(', '.join(COMMENT_MODULES)))
        if not uuid or not content:
            raise ConnectorError('uuid and content are required')
        data = {
            'content': content,
            'related': module,
            'related_uuid': uuid,
            'tag': params.get('tag') or '',
        }
        response = make_api_call(
            ENDPOINTS['comment_create'], 'POST', connector_info, config,
            body=build_wrapped_body(data))
        return unwrap_result(response, 'create comment')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


# -- files ---------------------------------------------------------------------

def download_file(config, params, connector_info):
    """Download an attachment (module 'attachment') or a SOC report (module
    'report') by its file portal UUID. The response carries the file base64
    encoded in file_content, with its filename and content type."""
    try:
        module = params.get('module')
        file_portal_uuid = params.get('file_portal_uuid')
        if module not in FILE_MODULES:
            raise ConnectorError('module must be one of: {0}'.format(', '.join(FILE_MODULES)))
        if not file_portal_uuid:
            raise ConnectorError('file_portal_uuid is required')
        response = make_api_call(
            ENDPOINTS['file_download'], 'GET', connector_info, config,
            params={'module': module, 'file-portal-uuid': file_portal_uuid})
        return unwrap_result(response, 'download file')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def download_files(config, params, connector_info):
    """Download several alert attachments in ONE call - the sync playbook's
    evidence step. Takes files (a list of file portal UUID strings, or of
    {portal_uuid} objects) and returns one outcome per uuid, in order:
    ok=True carries the file (filename, content_type, file_content base64),
    ok=False carries the portal's error text. A missing file never fails the
    whole call - per-file outcomes are the point, so the playbook can ledger
    attempts without the platform's loop-step error envelope (which collapses
    a partially-failed for_each into a single error object, losing the
    successful downloads). Attachments only: reports stay on the single-file
    operation."""
    try:
        files = params.get('files')
        if isinstance(files, str):
            # the playbook engine renders a list param as JSON text
            # (live-verified on 8.0.1); the typed model accepts it, so the
            # body must too
            try:
                files = json.loads(files)
            except ValueError:
                raise ConnectorError('files must be a JSON list of file portal UUIDs')
        if not isinstance(files, list):
            raise ConnectorError('files must be a list of file portal UUIDs')
        uuids = []
        for entry in files:
            fu = entry.get('portal_uuid') if isinstance(entry, dict) else entry
            if not isinstance(fu, str) or not fu.strip():
                raise ConnectorError('every files entry must carry a portal_uuid')
            uuids.append(fu.strip())
        outcomes = []
        for fu in uuids:
            try:
                response = make_api_call(
                    ENDPOINTS['file_download'], 'GET', connector_info, config,
                    params={'module': 'attachment', 'file-portal-uuid': fu})
                data = unwrap_result(response, 'download file')
                data['portal_uuid'] = fu
                data['ok'] = True
                outcomes.append(data)
            except ConnectorError as err:
                outcomes.append({'portal_uuid': fu, 'ok': False, 'error': str(err)})
        return outcomes
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


# -- service requests ----------------------------------------------------------

def get_service_request_list(config, params, connector_info):
    """Retrieve the service requests raised with the SOCaaS team; MSSP
    accounts can scope the list to one client with client_uuid."""
    try:
        client_uuid = params.get('client_uuid')
        if client_uuid:
            endpoint = ENDPOINTS['service_request_list_for_client'].format(client_uuid=client_uuid)
        else:
            endpoint = ENDPOINTS['service_request_list']
        response = make_api_call(endpoint, 'GET', connector_info, config)
        return unwrap_result(response, 'get service request list')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def create_service_request(config, params, connector_info):
    """Raise a service request with the SOCaaS team. client_name is only
    required for MSSP accounts managing multiple clients; attachment_files
    takes a list of {filename, content_type, file_content(base64)} objects."""
    try:
        title = params.get('title')
        sr_type = params.get('type')
        notification = params.get('notification')
        if not title or not notification:
            raise ConnectorError('title and notification are required')
        if sr_type not in SERVICE_REQUEST_TYPES:
            raise ConnectorError('type must be one of: {0}'.format(', '.join(SERVICE_REQUEST_TYPES)))
        data = _clean({
            'title': title,
            'type': sr_type,
            'notification': notification,
            'notes': params.get('notes'),
            'client_name': params.get('client_name'),
            'attachment_files': params.get('attachment_files'),
        })
        response = make_api_call(
            ENDPOINTS['service_request_create'], 'POST', connector_info, config,
            body=build_wrapped_body(data))
        return unwrap_result(response, 'create service request')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def get_service_request_details(config, params, connector_info):
    """Retrieve one service request by its UUID, including its timeline and
    attachments."""
    try:
        uuid = params.get('uuid')
        if not uuid:
            raise ConnectorError('uuid is required')
        response = make_api_call(
            ENDPOINTS['service_request_details'].format(uuid=uuid),
            'GET', connector_info, config)
        return unwrap_result(response, 'get service request details')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


# -- reports -------------------------------------------------------------------

def get_report_list(config, params, connector_info):
    """Retrieve the SOC reports available for download; MSSP accounts can
    scope the list to one client with client_uuid."""
    try:
        client_uuid = params.get('client_uuid')
        if client_uuid:
            endpoint = ENDPOINTS['report_list_for_client'].format(client_uuid=client_uuid)
        else:
            endpoint = ENDPOINTS['report_list']
        response = make_api_call(endpoint, 'GET', connector_info, config)
        return unwrap_result(response, 'get report list')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


# -- MSSP ----------------------------------------------------------------------

def get_client_list(config, params, connector_info):
    """Retrieve the MSSP client list. The client UUIDs it returns feed the
    per-client alert, service request and report operations."""
    try:
        response = make_api_call(ENDPOINTS['client_list'], 'GET', connector_info, config)
        return unwrap_result(response, 'get client list')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def get_onboarding_info(config, params, connector_info):
    """Retrieve the pre-onboarding information (collector and FortiAnalyzer
    Cloud options) used to compose an MSSP client onboarding request."""
    try:
        response = make_api_call(ENDPOINTS['onboarding_info'], 'GET', connector_info, config)
        return unwrap_result(response, 'get onboarding info')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


def create_onboarding_request(config, params, connector_info):
    """Submit an MSSP client onboarding request. The request body follows the
    OpenAPICustomerOnboardingRequest schema on the FortiAPI page; pass it as
    the payload parameter (the connector wraps it as the API expects)."""
    try:
        payload = params.get('payload')
        if not payload:
            raise ConnectorError('payload is required (the onboarding request object)')
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                raise ConnectorError('payload must be a JSON object or a JSON string')
        if not isinstance(payload, dict):
            raise ConnectorError('payload must be a JSON object')
        response = make_api_call(
            ENDPOINTS['onboarding_create'], 'POST', connector_info, config,
            body=build_wrapped_body(payload))
        return unwrap_result(response, 'create onboarding request')
    except ConnectorError:
        raise
    except Exception as err:
        logger.exception(err)
        raise ConnectorError(str(err))


operations = {
    'get_alert_list': get_alert_list,
    'get_alert_details': get_alert_details,
    'get_alert_records': get_alert_records,
    'get_sync_data': get_sync_data,
    'update_alert_status': update_alert_status,
    'get_comment_list': get_comment_list,
    'create_comment': create_comment,
    'download_file': download_file,
    'download_files': download_files,
    'get_service_request_list': get_service_request_list,
    'create_service_request': create_service_request,
    'get_service_request_details': get_service_request_details,
    'get_report_list': get_report_list,
    'get_client_list': get_client_list,
    'get_onboarding_info': get_onboarding_info,
    'create_onboarding_request': create_onboarding_request,
}
