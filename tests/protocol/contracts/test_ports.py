"""Missing node extensions fail closed with EXTENSION_MISSING."""

from __future__ import annotations

import pytest
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_services.agent_node.ports import Port, call, register, reset

pytestmark = pytest.mark.unit


def setup_function() -> None:
    reset()


def test_missing_extension_is_a_deny() -> None:
    with pytest.raises(DecisionError) as caught:
        call(Port.PROMOTION, {"proposal": "p-1"})
    assert caught.value.decision is Decision.DENY
    assert caught.value.reason_codes == (ReasonCode.EXTENSION_MISSING,)


def test_registered_extension_is_called() -> None:
    register(Port.BUNDLE_EXPORT, lambda payload: payload["watermark"] + 1)
    assert call(Port.BUNDLE_EXPORT, {"watermark": 4}) == 5
    with pytest.raises(ValueError):
        register(Port.BUNDLE_EXPORT, lambda payload: payload)


def test_each_port_fails_closed_on_its_own() -> None:
    register(Port.EVIDENCE, lambda payload: "seen")
    assert call(Port.EVIDENCE, None) == "seen"
    with pytest.raises(DecisionError):
        call(Port.BUNDLE_IMPORT, None)
