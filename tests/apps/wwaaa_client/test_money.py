"""Display formatting stays a string insertion. Amounts are not parsed as numbers."""

from wwaaa_client.money import asset_label, format_amount
from wwaaa_client.settings import Settings


def test_format_amount_inserts_the_decimal_point() -> None:
    assert format_amount("500391598", 6) == "500.391598"
    assert format_amount("391598", 6) == "0.391598"
    assert format_amount("600000000", 6) == "600.000000"
    assert format_amount("0", 6) == "0.000000"
    assert format_amount("10", 6) == "0.000010"
    assert format_amount("42", 0) == "42"
    assert format_amount("-1000000", 6) == "-1.000000"


def test_format_amount_keeps_digits_a_float_would_lose() -> None:
    assert format_amount("9007199254740993", 6) == "9007199254.740993"


def test_format_amount_returns_non_digits_unchanged() -> None:
    assert format_amount("12a", 6) == "12a"
    assert format_amount("", 6) == ""
    assert format_amount("10", -1) == "10"


def test_asset_label_names_only_the_fixture_asset() -> None:
    assert asset_label("knc:fixture:wwaa-poc") == "KNC (test credit)"
    assert asset_label("other:asset") == "other:asset"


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
