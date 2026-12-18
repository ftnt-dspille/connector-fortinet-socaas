"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

import json
from time import time

import requests
from connectors.core.connector import get_logger, ConnectorError
from connectors.core.utils import update_connnector_config

from .constants import FC_AUTH_TOKEN_URL, DEFAULT_TOKEN_TTL_SECONDS

logger = get_logger('fortinet-socaas')


class SOCAAS:
    """FortiCloud IAM token holder for the SOCaaS Portal API.

    The SOCaaS API user is a FortiCloud API user: its credentials ZIP carries
    the API ID (username), the password and the client id (the FortiCloud
    service id, "socaas" for this API). The connector exchanges them for an
    OAuth bearer token, refreshes it with the refresh token, and stores the
    current tokens back into the connector configuration so a restart does not
    force a fresh password grant.
    """

    def __init__(self, config):
        self.username = config.get("username")
        self.password = config.get("password")
        self.client_id = config.get("client_id") or "socaas"
        self.verify_ssl = config.get('verify_ssl', True)
        host = config.get("server") or ""
        if not host:
            raise ConnectorError("API Server URL is not configured")
        if host.startswith("http://") or host.startswith("https://"):
            self.host = host
        else:
            self.host = "https://{0}".format(host)
        if self.host.endswith("/"):
            self.host = self.host.rstrip("/")
        self.refresh_token = config.get("refreshToken")
        # Optional override of the FortiCloud token service (a lab mock or proxy).
        # Empty keeps the production token endpoint exactly as before.
        auth_base = (config.get("auth_base_url") or "").strip().rstrip("/")
        self.token_url = (auth_base + "/api/v1/oauth/token/") if auth_base else FC_AUTH_TOKEN_URL

    def get_new_token(self):
        """Request a fresh token with the password grant."""
        try:
            logger.info("Requesting a new SOCaaS token using the password grant")
            token_resp = self._request_token(use_refresh_token=False)
            return self._process_token_response(token_resp)
        except ConnectorError:
            raise
        except Exception as err:
            logger.error("Error generating new token: {0}".format(err))
            raise ConnectorError("Error generating new token: {0}".format(err))

    def refresh_existing_token(self):
        """Extend the session with the refresh token; fall back to the password grant."""
        try:
            if not self.refresh_token:
                logger.warning("No refresh token available, falling back to a new token")
                return self.get_new_token()
            logger.info("Refreshing the SOCaaS token")
            token_resp = self._request_token(use_refresh_token=True)
            return self._process_token_response(token_resp)
        except Exception as err:
            logger.warning("Token refresh failed: {0}. Falling back to a new token.".format(err))
            return self.get_new_token()

    def _process_token_response(self, token_resp):
        ts_now = time()
        result = {
            'expiresOn': (ts_now + token_resp.get('expires_in', DEFAULT_TOKEN_TTL_SECONDS)),
            'accessToken': token_resp.get("access_token"),
            'refreshToken': token_resp.get("refresh_token"),
        }
        if token_resp.get("refresh_token"):
            self.refresh_token = token_resp.get("refresh_token")
        return result

    def _request_token(self, use_refresh_token=False):
        headers = {'Content-Type': 'application/json'}
        if use_refresh_token:
            if not self.refresh_token:
                raise ConnectorError("No refresh token available")
            data = {
                "grant_type": "refresh_token",
                "refresh_token": self.refresh_token,
                "client_id": self.client_id,
            }
        else:
            if not self.username or not self.password:
                raise ConnectorError("API User and Password are required to obtain a token")
            data = {
                "username": self.username,
                "password": self.password,
                "client_id": self.client_id,
                "grant_type": "password",
            }
        logger.debug("Payload: {0}".format(
            {k: '***' if k in ['password', 'refresh_token'] else v for k, v in data.items()}
        ))
        try:
            response = requests.post(
                self.token_url, data=json.dumps(data), headers=headers,
                verify=self.verify_ssl, timeout=60,
            )
            logger.debug("Token response status: {0}".format(response.status_code))
            if response.status_code in [200, 201, 204]:
                return response.json()
            self._handle_error_response(response)
        except requests.exceptions.RequestException as e:
            error_msg = "Request error: {0}".format(str(e))
            logger.error(error_msg)
            raise ConnectorError(error_msg)

    def _handle_error_response(self, response):
        """The FortiCloud auth service answers bad credentials with 400 and an
        OAuth error body, not 401; surface the OAuth error_description."""
        error_msg = ''
        if response.text:
            try:
                err_resp = response.json()
                if err_resp and 'error' in err_resp:
                    failure_msg = err_resp.get('error_description', '')
                    error_msg = 'Response {0}: {1} \nError Message: {2}'.format(
                        response.status_code, response.reason, failure_msg
                    )
                else:
                    error_msg = 'Response {0}: {1} \nError Message: {2}'.format(
                        response.status_code, response.reason, response.text
                    )
            except ValueError:
                error_msg = 'Response {0}: {1} \nError Message: {2}'.format(
                    response.status_code, response.reason, response.text
                )
        else:
            error_msg = 'Response {0}: {1}'.format(response.status_code, response.reason)
        logger.error(error_msg)
        raise ConnectorError(error_msg)

    def validate_token(self, connector_config, connector_info):
        """Return a valid Bearer header, refreshing (or re-granting) when the
        stored token has expired. Expired tokens are persisted back to the
        connector configuration."""
        try:
            ts_now = time()
            # A saved configuration carries no token until the first grant (saving
            # clears it), so grant one here instead of failing the first action.
            no_token = not connector_config.get('accessToken')
            if no_token:
                logger.info('No access token in the connector configuration. Getting a new token.')
            expires = connector_config.get('expiresOn') or 0
            if no_token or ts_now > float(expires):
                if no_token:
                    token_resp = self.get_new_token()
                else:
                    logger.info("Token expired at {0}".format(expires))
                    if not self.refresh_token and connector_config.get('refreshToken'):
                        self.refresh_token = connector_config['refreshToken']
                    try:
                        token_resp = self.refresh_existing_token()
                    except Exception as err:
                        logger.warning("Token refresh failed: {0}. Getting a new token.".format(str(err)))
                        token_resp = self.get_new_token()
                connector_config['accessToken'] = token_resp['accessToken']
                connector_config['expiresOn'] = token_resp['expiresOn']
                if token_resp.get('refreshToken'):
                    connector_config['refreshToken'] = token_resp['refreshToken']
                update_connnector_config(
                    connector_info['connector_name'],
                    connector_info['connector_version'],
                    connector_config,
                    connector_config['config_id'],
                )
                return "Bearer {0}".format(connector_config.get('accessToken'))
            logger.debug("Token is valid")
            return "Bearer {0}".format(connector_config.get('accessToken'))
        except ConnectorError:
            raise
        except Exception as err:
            logger.error("Token validation error: {0}".format(str(err)))
            raise ConnectorError("Token validation error: {0}".format(str(err)))


def check(config, connector_info):
    """Health check: obtain or validate the bearer token, then verify the API
    answers an authenticated call (the MSSP client list, the lightest read)."""
    try:
        co = SOCAAS(config)
        if 'accessToken' not in config:
            logger.info("No existing token found. Generating a new token.")
            token_resp = co.get_new_token()
            config['accessToken'] = token_resp.get('accessToken')
            config['expiresOn'] = token_resp.get('expiresOn')
            config['refreshToken'] = token_resp.get('refreshToken')
            update_connnector_config(
                connector_info['connector_name'],
                connector_info['connector_version'],
                config,
                config['config_id'],
            )
        else:
            co.validate_token(config, connector_info)
        from .operations import make_api_call
        make_api_call("/client", 'GET', connector_info, config)
        return True
    except Exception as err:
        logger.error("Health check failed: {0}".format(str(err)))
        raise ConnectorError(str(err))
