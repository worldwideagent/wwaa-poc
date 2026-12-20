"""Read-only aggregation over the frozen ledger and node clients."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.mandates import ROOT_SIGN_SUITE, verify_signature_block
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose

from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.mesh_contract import InspectClient
from wwaa_services.ledger_node.contract import LedgerClientError, SequencerClient

from .anchors import VerificationAnchors
from .verification import verify_block


@dataclass(frozen=True, slots=True)
class RetiredWriter:
    """A verified transfer explains why this reader can no longer supply local records."""

    node_id: str
    account_id: str
    successor: str
    policy_epoch: str
    checkpoint_seq: str


def verified_retirement(
    ledger: SequencerClient, anchors: VerificationAnchors | None, node_id: str,
) -> RetiredWriter | None:
    """Check the signed change and the sequencer's current keyset at a verified checkpoint.

    A connection failure alone never establishes retirement. As for other account
    reads, the sequencer supplies the account state at the signed head (ruling 15).
    """
    if anchors is None or anchors.genesis is None:
        return None
    genesis = anchors.genesis
    original = next((rt for rt in genesis.runtimes.values() if rt.node_id == node_id), None)
    if original is None or original.owner_account_id is None:
        return None
    account = genesis.account(original.owner_account_id)
    root = account.cold_root_key
    status = ledger.get_account_status(account.account_id)
    envelope = status.active_rebind
    if root is None or not envelope or envelope["type"] != "client.rebind" or len(envelope["att"]) != 1:
        return None
    update = validate("client.rebind", envelope["payload"])
    target = next((rt for rt in genesis.runtimes.values() if rt.is_standby
                   and rt.delegate_key_id == update["new_delegate_key_id"]
                   and rt.kem_key.key_id == update.get("target_kem_key_id")), None)
    if target is None:
        return None
    state, keys = status.policy_state, status.keyset
    commitment = digest_text(record_digest("keyset", keys))
    update_id = digest_text(record_digest("client.rebind", update))
    policy_root = digest_text(digest(
        tag_for("client.rebind"), dumps({"rebind_digest": update_id, "keyset_commitment": commitment}),
    ))
    signature = envelope["att"][0]
    ctx = signature["ctx"]
    if not (
        status.account_id == account.account_id == update["account_id"] == keys["account_id"]
        == state["account_id"] == ctx["account_id"] == ctx["authority_id"]
        and str(account.policy_epoch) == update["expected_policy_epoch"] == ctx["policy_epoch"]
        and str(account.policy_epoch + 1) == update["policy_epoch"] == state["policy_epoch"] == keys["policy_epoch"]
        and update["predecessor_update_digest"] is None
        and ctx["keyset_commitment"] == account.keyset_commitment
        and ctx["audience"] == genesis.ledger.issuer
        and ctx["execution_domain_digest"] == status.execution_domain_digest == anchors.execution_domain_digest
        and update["writer_fence"] == status.active_writer_fence == ctx["validity_and_fence"]["writer_fence"]
        and keys["delegate_key_ids"] == [target.delegate_key_id]
        and keys["adjudicator_key_ids"] == [target.adjudicator_key.key_id]
        and keys["kem_key_id"] == target.kem_key.key_id and keys["cold_root_key_id"] == root.key_id
        and state["keyset_commitment"] == commitment and state["active_policy_root"] == policy_root
    ):
        return None
    if verify_signature_block(
        signature, expected_purpose=SignPurpose.POLICY_UPDATE, expected_payload_digest=update_id,
        expected_suite=ROOT_SIGN_SUITE, expected_key_id=root.key_id, key_record=root.key_record,
    ):
        return None
    head = ledger.get_latest_checkpoint().to_finalized_checkpoint()
    if not (
        head.signing_profile == genesis.validators.signing_profile
        and head.body["sequence"] == status.checkpoint_seq
        and head.body_digest == status.checkpoint_digest == state["checkpoint_digest"]
        and head.body["validator_set_digest"] == status.validator_set_digest == anchors.validator_set_digest
    ):
        return None
    seq = int(status.checkpoint_seq)
    previous = ledger.get_checkpoint(str(seq - 1)).to_finalized_checkpoint().to_dict() if seq else None
    if not verify_block(head.to_dict(), previous=previous, anchors=anchors).valid:
        return None
    return RetiredWriter(node_id, account.account_id, target.node_id, state["policy_epoch"], status.checkpoint_seq)


@dataclass(frozen=True, slots=True)
class HookNodeState:
    """One node's hook response or an explicit unavailable result."""

    node_id: str
    response: Any | None
    error: str | None


@dataclass(frozen=True, slots=True)
class HookSummary:
    """Fail-closed banner state and per-node demo-hook audit responses."""

    states: tuple[HookNodeState, ...]
    genesis_hooks_enabled: bool = False

    @property
    def enabled(self) -> bool | None:
        """True when genesis or a node reports enabled; None means indeterminate."""
        if self.genesis_hooks_enabled or any(
            state.response is not None and state.response.hooks_enabled for state in self.states
        ):
            return True
        if not self.states or any(state.error is not None for state in self.states):
            return None
        return False


def collect_hooks(
    nodes: dict[str, InspectClient],
    *,
    genesis_hooks_enabled: bool = False,
) -> HookSummary:
    """Read every configured node and retain failures beside successful responses."""
    states: list[HookNodeState] = []
    for node_id, client in sorted(nodes.items()):
        try:
            response = client.get_inspect_hooks()
        except (ServiceClientError, httpx.HTTPError, OSError, ValueError) as exc:
            states.append(HookNodeState(node_id, None, type(exc).__name__))
        else:
            states.append(HookNodeState(node_id, response, None))
    return HookSummary(tuple(states), genesis_hooks_enabled)


def unavailable_status(exc: Exception) -> int:
    """Preserve an upstream not-found result; refuse all other upstream failures."""
    if isinstance(exc, (LedgerClientError, ServiceClientError)) and exc.status_code == 404:
        return 404
    return 503
