"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

from connectors.core.connector import get_logger, ConnectorError, Connector
from pydantic import ValidationError
from .operations import operations
from .socaas_api_auth import check as _check_health
from .typed import validate_input

logger = get_logger('fortinet-socaas')


class FortiSOCaaS(Connector):
    def execute(self, config, operation, params, **kwargs):
        try:
            connector_info = {"connector_name": self._info_json.get('name'),
                              "connector_version": self._info_json.get('version')}
            operation_name = operation
            operation = operations.get(operation_name)
            if not operation:
                raise ConnectorError("Unsupported Operation")
            # Parameters are checked against the operation's input model before any request.
            try:
                validate_input(operation_name, params)
            except ValidationError as err:
                raise ConnectorError('Invalid parameters for {0}: {1}'.format(
                    operation_name,
                    '; '.join('.'.join(str(loc) for loc in e.get('loc', ()) or ())
                              + (' ' if e.get('msg') else '') + str(e.get('msg', ''))
                              for e in err.errors())))
            return operation(config, params, connector_info)
        except ConnectorError:
            raise
        except Exception as err:
            logger.error(str(err))
            raise ConnectorError(str(err))

    def check_health(self, config):
        logger.info('starting health check')
        connector_info = {"connector_name": self._info_json.get('name'),
                          "connector_version": self._info_json.get('version')}
        _check_health(config, connector_info)
        logger.info('completed health check no errors')
