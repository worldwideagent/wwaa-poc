"""Read-only monitor of finalized checkpoints on the ledger network."""
from __future__ import annotations

import os
from pathlib import Path
from threading import Lock

import uvicorn
from fastapi import FastAPI, HTTPException

from wwaa_ledger.quorum import SigningProfile, verify_quorum
from wwaa_services.bootstrap.genesis import load
from wwaa_services.ledger_node.contract import SequencerClient


def build_app(client, genesis) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    lock = Lock()
    observed: dict[int, str] = {}

    @app.get("/healthz")
    @app.get("/v1/watch/head")
    def inspect_head() -> dict:
        """Independently check quorum and flag any change to a witnessed head."""
        with lock:
            try:
                block = client.get_latest_checkpoint().to_finalized_checkpoint()
                height = int(block.body["sequence"])
                if observed and height < max(observed):
                    raise ValueError("watermark regression")
                if height not in observed:
                    if SigningProfile.parse(block.signing_profile) != SigningProfile.PRODUCTION_128S:
                        raise ValueError("unexpected signing profile")
                    verdict = verify_quorum(
                        block.signatures, body=block.body,
                        validator_set=dict(genesis.validators.validator_set),
                        key_records=genesis.validator_keys_by_id(),
                        signing_profile=SigningProfile.PRODUCTION_128S,
                        expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
                    )
                    if not verdict.finalized:
                        raise ValueError("invalid quorum")
                    observed[height] = block.body_digest
                if observed[height] != block.body_digest:
                    raise ValueError("conflicting checkpoint")
                return {"sequence": height, "digest": block.body_digest, "verified": True}
            except Exception as exc:
                raise HTTPException(503, "Unable to verify the checkpoint") from exc

    return app


if __name__ == "__main__":
    app = build_app(SequencerClient(os.environ["WWAA_LEDGER_URL"]), load(Path("/etc/wwaa/genesis/genesis.json")))
    config = uvicorn.Config(app, os.environ["WWAA_BIND_ADDRESS"], int(os.environ["WWAA_PORT"]), access_log=False)
    uvicorn.Server(config).run()
