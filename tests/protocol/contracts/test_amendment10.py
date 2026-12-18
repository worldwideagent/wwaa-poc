"""Amendment 10: genesis-seeded memory events and revision status."""

from __future__ import annotations

import pytest
import wwaa_core.types.spine as spine_contract
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest_text
from wwaa_core.types import SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D
from wwaa_core.types.spine import GENESIS_SEEDED, MemoryEvent, SpineBom, genesis_seeded_event_example

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_REQUEST_DIGEST = (
    "s512:0035d2e158a8b64c445c356485d2e36d83d6fe81dbc954ff38802f828437b94d"
    "876833926edea47a93150797752586a71eaea1fdf3d2fcab8f99f2e49ee14cdc"
)
_OTHER_KINDS = tuple(
    kind
    for kind in next(field.args["values"] for field in MemoryEvent.fields if field.name == "event_type")
    if kind != "GENESIS_SEEDED"
)
_EXTRAS = (
    {"genesis_digest": D(96), "seed_index": "0"},
    {"genesis_digest": D(96)},
    {"seed_index": "0"},
)


def _example_digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def test_published_example_digests_are_unchanged() -> None:
    assert _example_digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _example_digest("signed.context") == _CONTEXT_DIGEST
    assert _example_digest("signer.request") == _REQUEST_DIGEST
    event = example_for("spine.memory_event")
    assert event["event_type"] == "REVISION_APPENDED"
    assert "genesis_digest" not in event
    assert "seed_index" not in event
    assert dumps(validate("spine.memory_event", event)) == dumps(event)
    bom = example_for("spine.bom")
    assert "status" not in bom["dependencies"][0]
    assert dumps(validate("spine.bom", bom)) == dumps(bom)


def test_genesis_seeded_event_validates() -> None:
    validated = validate("spine.memory_event", genesis_seeded_event_example())
    assert validated["event_type"] == "GENESIS_SEEDED"
    assert validated["genesis_digest"] == D(96)
    assert validated["seed_index"] == "0"
    later = genesis_seeded_event_example()
    later["position"] = "2"
    later["prev_digest"] = D(91)
    later["seed_index"] = "12"
    assert validate("spine.memory_event", later)["seed_index"] == "12"


def test_genesis_seeded_event_requires_both_fields() -> None:
    bare = example_for("spine.memory_event")
    bare["event_type"] = "GENESIS_SEEDED"
    with pytest.raises(SchemaError, match="requires genesis_digest and seed_index"):
        validate("spine.memory_event", bare)
    digest_only = genesis_seeded_event_example()
    del digest_only["seed_index"]
    with pytest.raises(SchemaError, match="requires genesis_digest and seed_index"):
        validate("spine.memory_event", digest_only)
    index_only = genesis_seeded_event_example()
    del index_only["genesis_digest"]
    with pytest.raises(SchemaError, match="requires genesis_digest and seed_index"):
        validate("spine.memory_event", index_only)


@pytest.mark.parametrize("kind", _OTHER_KINDS)
@pytest.mark.parametrize("extra", _EXTRAS)
def test_genesis_fields_are_refused_on_other_kinds(kind: str, extra: dict[str, str]) -> None:
    event = example_for("spine.memory_event")
    event["event_type"] = kind
    event.update(extra)
    with pytest.raises(SchemaError, match="refused on this event kind"):
        validate("spine.memory_event", event)


def test_genesis_fields_refuse_null_and_a_non_string_index() -> None:
    event = genesis_seeded_event_example()
    event["genesis_digest"] = None
    with pytest.raises(SchemaError, match="null is not allowed"):
        validate("spine.memory_event", event)
    event = genesis_seeded_event_example()
    event["seed_index"] = None
    with pytest.raises(SchemaError, match="null is not allowed"):
        validate("spine.memory_event", event)
    event = genesis_seeded_event_example()
    event["seed_index"] = 0
    with pytest.raises(SchemaError, match="integer string"):
        validate("spine.memory_event", event)
    event = genesis_seeded_event_example()
    event["seed_index"] = "01"
    with pytest.raises(SchemaError, match="integer string"):
        validate("spine.memory_event", event)
    event = genesis_seeded_event_example()
    event["genesis_digest"] = "s512:abcd"
    with pytest.raises(SchemaError, match="s512:"):
        validate("spine.memory_event", event)


def test_genesis_seeded_constant_matches_the_frozen_enum_and_example() -> None:
    kinds = next(field.args["values"] for field in MemoryEvent.fields if field.name == "event_type")
    dependencies = next(field for field in SpineBom.fields if field.name == "dependencies")
    members = dependencies.args["item"].args["fields"]
    statuses = next(field.args["values"] for field in members if field.name == "status")
    assert GENESIS_SEEDED == next(kind for kind in kinds if kind == GENESIS_SEEDED)
    assert GENESIS_SEEDED == next(kind for kind in statuses if kind == GENESIS_SEEDED)
    assert genesis_seeded_event_example()["event_type"] == GENESIS_SEEDED
    assert "GENESIS_SEEDED" in spine_contract.__all__


def test_bom_dependency_accepts_genesis_seeded_status() -> None:
    bom = example_for("spine.bom")
    bom["dependencies"][0]["status"] = "GENESIS_SEEDED"
    assert validate("spine.bom", bom)["dependencies"][0]["status"] == "GENESIS_SEEDED"
    bom["dependencies"][0]["status"] = "SEEDED"
    with pytest.raises(SchemaError, match="closed set"):
        validate("spine.bom", bom)
