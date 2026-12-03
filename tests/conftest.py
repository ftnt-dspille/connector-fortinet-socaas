"""Offline test fixtures for the Fortinet FortiGuard SOCaaS connector.

- Stubs the FortiSOAR connector SDK modules the connector imports (connectors.*).
- Registers the repo root as the importable package ``socaas`` so the relative
  imports in the connector work outside the platform.
- Starts tests/fake_socaas.py on a loopback port and points the connector at
  it with a preset access token. Every request goes over real HTTP.
"""
from __future__ import annotations

import importlib
import logging
import sys
import time
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

saved_configs: list = []


def _stub(name, **attrs):
    if name in sys.modules:
        return sys.modules[name]
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


class ConnectorError(Exception):
    pass


class Connector:  # base class stub
    pass


def get_logger(name):
    return logging.getLogger(name)


_stub("connectors")
_stub("connectors.core")
_stub("connectors.core.connector", ConnectorError=ConnectorError, get_logger=get_logger, Connector=Connector)
_stub("connectors.core.utils",
      update_connnector_config=lambda name, version, config, config_id: saved_configs.append(
          {"connector_name": name, "connector_version": version, "config_id": config_id}))

pkg = types.ModuleType("socaas")
pkg.__path__ = [str(REPO)]
sys.modules["socaas"] = pkg

from fake_socaas import FakeSOCAAS  # noqa: E402  (import after the stubs)


@pytest.fixture
def fake():
    with FakeSOCAAS() as server:
        yield server


@pytest.fixture
def config(fake):
    """Connector configuration pointed at the fake. The token is preset and
    fresh, so no login runs; the token-endpoint tests re-point FC_AUTH_TOKEN_URL
    at the fake themselves."""
    return {
        "server": fake.base,
        "username": "api-user@sample.invalid",
        "password": "fake-password",
        "client_id": "socaas",
        "verify_ssl": False,
        "accessToken": fake.token,
        "expiresOn": time.time() + 3600,
        "refreshToken": fake.refresh_token,
        "config_id": "fake-config-id",
        "connector_info": {"connector_name": "fortinet-socaas", "connector_version": "1.0.0"},
    }


@pytest.fixture
def ops():
    return importlib.import_module("socaas.operations")


def call(ops_module, config, operation, params, connector_info=None):
    """Run one operation the way the platform does: a fresh config copy per
    call, with the connector_info the connector class injects."""
    info = connector_info or {"connector_name": "fortinet-socaas", "connector_version": "1.0.0"}
    return ops_module.operations[operation](dict(config), params, info)


def call_raises(ops_module, config, operation, params, match=None):
    """Assert the operation raises ConnectorError; return the message."""
    from connectors.core.connector import ConnectorError as CE
    try:
        call(ops_module, config, operation, params)
    except CE as err:
        message = str(err)
        if match:
            assert match in message, "expected {0!r} in error, got: {1}".format(match, message)
        return message
    raise AssertionError("expected ConnectorError from {0}".format(operation))
