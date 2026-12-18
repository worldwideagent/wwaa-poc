"""The guest package does not format amounts. Settings still parse the environment."""

from wwaaa_client.settings import Settings


def test_settings_defaults_and_bind(monkeypatch: object) -> None:
    # monkeypatch is a pytest fixture. Typed loosely so this file stays small.
    from pytest import MonkeyPatch

    assert isinstance(monkeypatch, MonkeyPatch)
    for name in (
        "WWAA_UI_BIND",
        "WWAA_NODE_URL",
        "WWAA_APP_TOKEN",
        "WWAA_APP_TOKEN_FILE",
        "WWAA_PUBLIC_ORIGIN",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.ui_bind == "127.0.0.1:8081"
    assert settings.node_url == ""
    assert settings.app_token == ""
    assert settings.public_origin == "http://guest.localhost:8081"
    assert settings.bind_host_port() == ("127.0.0.1", 8081)


def test_bind_rejects_a_missing_port() -> None:
    import pytest

    settings = Settings("127.0.0.1", "", "", "http://guest.localhost:8081")
    with pytest.raises(ValueError):
        settings.bind_host_port()
