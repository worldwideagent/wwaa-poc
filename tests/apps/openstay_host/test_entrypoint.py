"""Environment-driven standalone entrypoint settings."""

import pytest
from openstay_host.__main__ import Settings
from openstay_host.fixture import FixtureState, InMemoryHostDataPort
from openstay_host.sdk_adapter import SdkHostDataPort


def test_settings_default_to_standalone_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "WWAA_UI_BIND",
        "WWAA_NODE_URL",
        "WWAA_APP_TOKEN",
        "WWAA_APP_TOKEN_FILE",
        "WWAA_PUBLIC_ORIGIN",
        "WWAA_FIXTURE_STATE",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_environment()
    assert settings.listener() == ("127.0.0.1", 8082)
    assert settings.public_origin == "http://host.localhost:8082"
    assert isinstance(settings.data_port(), InMemoryHostDataPort)


def test_settings_read_all_live_connection_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WWAA_APP_TOKEN_FILE", raising=False)
    monkeypatch.setenv("WWAA_UI_BIND", "0.0.0.0:8082")
    monkeypatch.setenv("WWAA_NODE_URL", "http://alex-node:7100/agent/v1")
    monkeypatch.setenv("WWAA_APP_TOKEN", "test-app-token")
    monkeypatch.setenv("WWAA_PUBLIC_ORIGIN", "http://host.localhost:8082")
    settings = Settings.from_environment()
    assert settings.listener() == ("0.0.0.0", 8082)
    assert settings.node_url == "http://alex-node:7100/agent/v1"
    assert settings.app_token == "test-app-token"
    port = settings.data_port()
    assert isinstance(port, SdkHostDataPort)
    port.close()


def test_fixture_state_can_drive_a_standalone_demo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WWAA_NODE_URL", raising=False)
    monkeypatch.setenv("WWAA_FIXTURE_STATE", "hold_unknown")
    port = Settings.from_environment().data_port()
    assert isinstance(port, InMemoryHostDataPort)
    assert port.state is FixtureState.HOLD_UNKNOWN


def test_live_mode_requires_the_app_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WWAA_NODE_URL", "http://alex-node:7100/agent/v1")
    monkeypatch.delenv("WWAA_APP_TOKEN", raising=False)
    monkeypatch.delenv("WWAA_APP_TOKEN_FILE", raising=False)
    with pytest.raises(ValueError, match="WWAA_APP_TOKEN"):
        Settings.from_environment().data_port()


def test_live_mode_reads_the_app_token_file(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    token_file = tmp_path / "app-token"
    token_file.write_text("file-token\n")
    monkeypatch.setenv("WWAA_NODE_URL", "http://alex-node:7100")
    monkeypatch.delenv("WWAA_APP_TOKEN", raising=False)
    monkeypatch.setenv("WWAA_APP_TOKEN_FILE", str(token_file))
    port = Settings.from_environment().data_port()
    assert isinstance(port, SdkHostDataPort)
    port.close()
