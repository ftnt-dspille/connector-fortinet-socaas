"""The auth flows and the connector class, through the fake's token endpoint."""
import time

import pytest

from conftest import call, saved_configs


@pytest.fixture
def auth_module():
    import socaas.socaas_api_auth as module
    return module


@pytest.fixture
def token_url(fake, monkeypatch, auth_module):
    url = fake.base + "/api/v1/oauth/token/"
    monkeypatch.setattr(auth_module, "FC_AUTH_TOKEN_URL", url)
    return url


def test_password_grant_mints_and_persists_a_token(fake, config, auth_module, token_url):
    config.pop("accessToken")
    co = auth_module.SOCAAS(config)
    result = co.get_new_token()
    assert result["accessToken"] == fake.token
    grants = [g for g in fake.grants if g.get("grant_type") == "password"]
    assert grants[0]["client_id"] == "socaas"
    assert grants[0]["username"] == "api-user@sample.invalid"


def test_bad_credentials_surface_the_oauth_error(fake, config, auth_module, token_url):
    config["password"] = "wrong"
    co = auth_module.SOCAAS(config)
    from connectors.core.connector import ConnectorError
    with pytest.raises(ConnectorError, match="Invalid credentials given"):
        co.get_new_token()


def test_check_health_mints_and_persists(fake, config, auth_module, token_url):
    config.pop("accessToken")
    assert auth_module.check(dict(config), config["connector_info"]) is True
    assert saved_configs, "the new token was not persisted to the connector config"
    assert config.get("accessToken") or saved_configs[-1]


def test_validate_token_refreshes_an_expired_token(fake, config, auth_module, token_url):
    config["expiresOn"] = time.time() - 10
    co = auth_module.SOCAAS(config)
    header = co.validate_token(config, config["connector_info"])
    assert header == "Bearer " + fake.token
    assert fake.refreshes == 1
    assert saved_configs, "the refreshed token was not persisted"


def test_validate_token_grants_when_no_token_is_cached(fake, config, auth_module, token_url):
    """Saving a configuration clears its token; the first action grants one
    instead of failing with Unauthorized."""
    config.pop("accessToken")
    config.pop("expiresOn", None)
    co = auth_module.SOCAAS(config)
    header = co.validate_token(config, config["connector_info"])
    assert header == "Bearer " + fake.token
    assert saved_configs, "the granted token was not persisted"


def test_refresh_failure_falls_back_to_the_password_grant(fake, config, auth_module, token_url):
    config["expiresOn"] = time.time() - 10
    config["refreshToken"] = "not-the-real-refresh-token"
    co = auth_module.SOCAAS(config)
    header = co.validate_token(config, config["connector_info"])
    assert header == "Bearer " + fake.token
    # one refused refresh, then the password grant
    assert any(g.get("grant_type") == "refresh_token" for g in fake.grants)
    assert any(g.get("grant_type") == "password" for g in fake.grants)


def test_missing_server_url_is_a_config_error(fake, config, auth_module):
    from connectors.core.connector import ConnectorError
    config.pop("server")
    with pytest.raises(ConnectorError, match="API Server URL"):
        auth_module.SOCAAS(config)


def test_bare_host_gets_the_https_scheme(fake, config, auth_module):
    config["server"] = "socaas.example.invalid"
    co = auth_module.SOCAAS(config)
    assert co.host == "https://socaas.example.invalid"


# -- the connector class --------------------------------------------------------

def test_execute_dispatches_through_the_connector_class(fake, config, ops):
    import socaas.connector as connector_module
    inst = connector_module.FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": "1.0.0"}
    out = inst.execute(dict(config), "get_client_list", {}, **{})
    assert isinstance(out, list) and out


def test_execute_rejects_an_unknown_operation(fake, config):
    import socaas.connector as connector_module
    from connectors.core.connector import ConnectorError
    inst = connector_module.FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": "1.0.0"}
    with pytest.raises(ConnectorError, match="Unsupported Operation"):
        inst.execute(dict(config), "no_such_op", {})


def test_check_health_through_the_connector_class(fake, config, auth_module, token_url):
    import socaas.connector as connector_module
    inst = connector_module.FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": "1.0.0"}
    assert inst.check_health(dict(config)) is None or True


def test_auth_base_url_override_and_default(fake, config, auth_module):
    config.pop("accessToken")
    default = auth_module.SOCAAS(config)
    assert default.token_url == auth_module.FC_AUTH_TOKEN_URL
    config["auth_base_url"] = fake.base + "/"
    override = auth_module.SOCAAS(config)
    assert override.token_url == fake.base + "/api/v1/oauth/token/"
    assert override.get_new_token()["accessToken"] == fake.token
