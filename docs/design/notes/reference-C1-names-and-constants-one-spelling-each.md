## Reference C1 - Names and constants (one spelling each)

`<p>` = `sam|nomad|alex|maya` (runtimes); owners = `sam|alex|maya`. † = named here because no appendix or ruling fixes it (see GAPS). Tested source of names, uids, ports, addresses: `deploy/services.manifest.yaml`.

### 1 Repository layout

| Path | Plane | Owner WP |
|---|---|---|
| `protocol/wwaa_core/` | protocol | 0B (`errors.py`, `dst.py`, `canonical.py`, `types/`), P1 (`crypto_pq/`), P2, P4, P5, P6 |
| `protocol/wwaa_ledger/` | protocol | 0B (`txtypes.py`), P3, P7 |
| `protocol/wwaa_services/{agent_node,isolated_signer,ledger_node,owner_console,cold_device,inspector,bootstrap,import_verifier}/` | protocol | N1a-c, P8, N2, N3, N3, N4, N5, VF2 |
| `protocol/wwaa_verify2/` | protocol, stdlib only | VF1 |
| `protocol/schemas/{wire,vectors}/` | contract | 0B |
| `sdk/wwaa_app_sdk/` | bridge | 0B (generated `models.py`, `api.py`), S1 |
| `apps/{openstay_host,wwaaa_client,nomad_client,turnover_oracle}/` | application | A1, A2, A3, A4 |
| `scenarios/{narrative,redteam,control}/` | harness | E1-E2, E3-E4, H1 |
| `deploy/{base,app,edge,smoke}/`, `deploy/compose*.yaml`, `deploy/versions.env` | deployment | 0A base; 0D edge, smoke; D1 the rest and every compose file |
| `tests/` (section 9) | test | per `OWNERS.yaml` |
| `Makefile`, `mk/<ID>.mk`, `tools/`, `scripts/run_demo.py`, `OWNERS.yaml`, `.importlinter`, `reconciliation/register.yaml`, five root documents | root | 0A; BS (`.importlinter`, `BOUNDARIES.md`); 0B register; X1 documents |

### 2 Distributions and imports

| Distribution | Import packages | Allowed dependencies |
|---|---|---|
| `wwaa-protocol` (extra `services`) | `wwaa_core`, `wwaa_ledger`, `wwaa_services` | `oqs` only in `wwaa_core.crypto_pq`; secret operations in `wwaa_core.crypto_pq.secret` |
| `wwaa-verify2` | `wwaa_verify2` | none |
| `wwaa-app-sdk` | `wwaa_app_sdk` | `httpx`, `pydantic` |
| `openstay-host`, `wwaaa-client`, `nomad-client`, `turnover-oracle` | same with underscores | SDK, `fastapi`, `uvicorn`, `jinja2`, `python-multipart` |
| not packaged | `scenarios.narrative`, `scenarios.control` (HTTP only), `scenarios.redteam` (`wwaa_core`) | |

Entry points: `python -m wwaa_services.<service>`, `python -m <app_pkg>`, `python -m scenarios.<part>`.

### 3 Services, images, uids, ports

Image names are `wwaa-poc/<name>:local`†.

| Service | Image | uid | Listener |
|---|---|---|---|
| `<p>-signer` | `signer` | 10001 | sockets |
| `<p>-node` | `protocol` | 10002 | 7000 WWAP border (`mesh`); 7100 Local Agent API (`app-<p>`), base `http://<p>-node:7100/agent/v1` |
| `validator-1..3`; `ledger-sequencer`; `watchtower` | `protocol` | 10003 | 7300; 7200; 7310† |
| `owner-console`; `inspector` | `protocol` | 10004; 10005 | 8090; 8080 |
| `cold-device` | `signer` | 10006 | socket |
| `nomad-verify2` | `verify2` | 10007 | socket |
| `bootstrap` (one-shot) | `protocol` | 10009 | none |
| `wwaaa-client-app`, `openstay-host-app`, `nomad-client-app`, `turnover-oracle-app` | `app-wwaaa-client`, `app-openstay-host`, `app-nomad-client`, `app-turnover-oracle` | 20001, 20002, 20003, 20004 | 8081, 8082, 8083, 8085† (health only) |
| `scenario-runner`; `redteam-actor` | `harness`; `redteam` | 30002; 30003 | 8084; 7700 |
| `edge-proxy`; `edge-lan` [lan]; `ollama-gateway` [ollama], alias `ollama.internal` | `edge` | 30001; 30001; 30004 | published ports; 11434 |
| `vol-init` (one-shot) | `edge` | 0 with CHOWN, FOWNER, DAC_OVERRIDE | none |
| `tests`, `stack-tests` (run only) | `test` | 30009† | none |

- **Base images:** `wwaa-poc/protocol-base`, `wwaa-poc/app-base`, built on `python:3.12-slim@sha256:<digest>`.
- **gids:** 10020 signer sockets (0660; signer accepts peer uid 10002); 10021 cold socket (peer uid 10004); 10022† verify2 socket.
- **Compose:** project `wwaa-poc`†; `deploy/compose.yaml` includes `compose.protocol.yaml`, `compose.apps.yaml`, `compose.harness.yaml`; profiles `lan` and `ollama` only; label `wwaa.plane`† = `protocol|application|harness|deployment`.
- **Health:** `GET /healthz` on every HTTP listener.

**Published by `edge-proxy` on 127.0.0.1** (each UI listens on the same number in-network)

| Port | UI | Origin |
|---|---|---|
| 8080 | inspector | `inspector.localhost` |
| 8081 | `wwaaa-client-app` | `guest.localhost` |
| 8082 | `openstay-host-app` | `host.localhost` |
| 8083 | `nomad-client-app` | `nomad.localhost` |
| 8084 | demo control page | `control.localhost`† |
| 8090 | owner console | `owner.localhost` |

`lan` profile: `0.0.0.0:9081-9083` map to 8081-8083. Demo hooks listen on 7900†, `hooks` network only.

### 4 Networks

All in `10.213.77.0/24`; all `internal: true` except `edge`. Signers, `cold-device`, `nomad-verify2`, `vol-init`, `bootstrap`: `network_mode: none`.

| Network | Subnet | Members |
|---|---|---|
| `mesh` | .0/28 | nodes, sequencer, validators, watchtower, owner-console, inspector, redteam-actor |
| `app-sam`, `app-nomad`, `app-alex`, `app-maya` | .24, .32, .40, .48 /29 | `<p>-node` plus `wwaaa-client-app`, `nomad-client-app`, `openstay-host-app`, `turnover-oracle-app` respectively |
| `ui-wwaaa`, `ui-openstay`, `ui-nomad`, `ui-console`, `ui-inspector` | .56, .64, .72, .80, .88 /29 | edge-proxy plus one UI |
| `harness` | .96/29 | scenario-runner, edge-proxy, redteam-actor |
| `ui-control`† | .104/29 | edge-proxy, scenario-runner |
| `hooks` | .112/28 | scenario-runner, nodes, sequencer |
| `llm-wwaaa` [ollama] | .128/29 | wwaaa-client-app, ollama-gateway |
| `edge` | .136/29 | edge-proxy; under profiles edge-lan, ollama-gateway |

### 5 Volumes

Pattern: `<service>-<purpose>`.

| Volume | Mounted by | Path |
|---|---|---|
| `<p>-signer-keys` | signer only | `/var/lib/wwaa/keys` |
| `<p>-signer-sock` | signer, own node | `/run/wwaa/signer/{delegate,adjudicator,kem}.sock` |
| `<p>-node-data` | node | `/var/lib/wwaa/data` |
| `validator-<n>-keys`, `validator-<n>-data` | that validator | as above |
| `ledger-sequencer-data`, `watchtower-data`, `owner-console-data` | that service | `/var/lib/wwaa/data` |
| `cold-device-keys`; `cold-device-sock` | cold-device; plus owner-console | keys; `/run/wwaa/cold/cold.sock` |
| `nomad-verify2-sock` | nomad-verify2, nomad-node | `/run/wwaa/verify2/verify2.sock` |
| `redteam-actor-keys` | redteam-actor | keys |
| `<holder>-pub`† (4 signers, 3 validators, cold-device, redteam-actor) | holder rw, bootstrap ro | `/var/lib/wwaa/pub` |
| `genesis` | bootstrap rw; protocol services ro | `/etc/wwaa/genesis/genesis.json` |
| `wwaaa-client-app-data`, `openstay-host-app-data`, `nomad-client-app-data` | that app | `/var/lib/app` |

### 6 Environment variables

| Variable | Set on | Value |
|---|---|---|
| `WWAA_RUNTIME`†; `WWAA_VALIDATOR_ID`† | nodes, signers; validators | `<p>`; `validator-<n>` |
| `WWAA_BORDER_BIND`†, `WWAA_API_BIND`†, `WWAA_UI_BIND`†, `WWAA_HOOKS_BIND`† | listeners | static `<address>:<port>`, never `0.0.0.0` |
| `WWAA_LEDGER_URL`† | mesh clients | `http://ledger-sequencer:7200` |
| `WWAA_NODE_URL`†, `WWAA_APP_TOKEN`† | apps (token also on own node) | `http://<p>-node:7100/agent/v1` |
| `WWAA_PUBLIC_ORIGIN`†; `WWAA_CONSOLE_ORIGIN`† | UIs; nodes | e.g. `http://guest.localhost:8081`; `http://owner.localhost:8090` |
| `WWAA_SUBNET_PREFIX`† | compose | `10.213.77` |
| `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_S` | `wwaaa-client-app` only | unset = deterministic; `http://ollama.internal:11434`; 45 |
| `PYTHONDONTWRITEBYTECODE=1`, `HOME=/tmp`, `SQLITE_TMPDIR=/tmp` | all | fixed |
| `LAN=1`, `WP=<ID>`, `K=<expr>` | make | |

### 7 Make targets

- **Public:** `setup`, `web`, `demo`, `test`, `test-stack`.
- **Build:** `setup` (only networked step) = `base build smoke bench`; `topology-smoke`; `contracts-check`; `schemas-update` (sole snapshot writer).
- **Tests:** `wp WP=<ID>`; `test-protocol`, `test-sdk`, `test-apps` (in app images), `test-verify2`; `boundaries-static`, `boundaries-stack`, `boundaries`.
- **`test`:** `boundaries-static`, then `pytest -m "not stack"` in one networkless container.
- **`test-stack`:** `up` detached and healthy, then `compose run --rm stack-tests` (`boundaries-stack`, `pytest -m stack`).
- **Stack:** `up`, `down`, `web` (prints six URLs), `demo`, `logs`, `clean`.
- **Other:** `help`, `audit`, `docs-check`. Work-package fragments in `mk/<ID>.mk` use the prefix `<id>-`.

### 8 Schemas, digests, suites

| Item | Canonical |
|---|---|
| API snapshot | `protocol/schemas/local_agent_api.v1.openapi.json`; SDK keeps a byte-identical copy |
| Other snapshots† | `protocol/schemas/{wwap_border,ledger,owner,inspect,hooks}.v1.openapi.json`; `scenarios/control/harness.v1.openapi.json` |
| Wire schemas; vectors; pins | `protocol/schemas/wire/<type>.schema.json`; `protocol/schemas/vectors/`; `protocol/schemas/VERSIONS.lock` |
| Tag registry | `protocol/schemas/tags.v1.json`†, mirrored by `wwaa_core/dst.py` |
| Digest | `H(tag,x) = SHAKE256(u8(len(tag)) ‖ tag ‖ x)`, 64 bytes; tag `wwaa-poc/v1/<type>`; text `s512:<128 lower-case hex>`; fields end `_digest` except `term_cid`, `app_schema_cid` |
| `<type>` | wire type verbatim (`commerce.quote`, `ledger.checkpoint`, `spine.revision`, …); non-wire†: `terms`, `app_schema`, `action_intent`, `key`, `validator_set`, `merkle.root`, `royalty_policy`, `sealed.kdf`, `token` |
| Merkle | leaf `SHAKE256(0x00 ‖ JCS)`, node `SHAKE256(0x01 ‖ L ‖ R)`, root `H(wwaa-poc/v1/merkle.root, u64be(n) ‖ tree)` |
| Signature | `sign_with_ctx_str(JCS(signed context), b"wwaa-poc/v1")`; envelope `wwap.envelope/1` |
| Suite ids† to liboqs | `slh-dsa-shake-128s` → `SLH_DSA_PURE_SHAKE_128S` (signature 7,856); `slh-dsa-shake-128f` → `SLH_DSA_PURE_SHAKE_128F` (17,088); `frodokem-640-shake-salted` → `FrodoKEM-640-SHAKE` (ciphertext 9,752); `hash_suite` `shake256-512` |
| Signer operations | `SIGN_DISPATCH`, `SIGN_WWAP_ENVELOPE`, `SIGN_CHILD_MANDATE`, `PREPARE_ROTATION`, `APPLY_POLICY_UPDATE`; `SIGN_SPINE_DECISION`; `KEM_DECAPSULATE`; `GET_PUBLIC`, `GET_STATS`; cold: `SIGN_ROOT_MANDATE`, `SIGN_POLICY_UPDATE`, `SIGN_APPROVAL`; result `SIGNED|REFUSED|INDETERMINATE` |
| Capabilities | `read`, `draft`, `ingest`, `handler`, `sealed.open` |
| Asset | `knc:fixture:wwaa-poc`, exponent 6; `ALPHA_Q = 0xffffb1d14e3c1e09` |

### 9 Decisions, reason codes, tests

| `decision` | `sub_state` | HTTP on `POST /drafts` | `reason_codes` |
|---|---|---|---|
| `ALLOW` | `DISPATCHED`, `CONFIRMED` | 202, 200 | none |
| `INDETERMINATE` | `NEEDS_APPROVAL` | 202 | `APPROVAL_REQUIRED` |
| `INDETERMINATE` | `PENDING` | 202 | `RESERVATION_PENDING`, `EFFECT_UNKNOWN` |
| `INDETERMINATE` | `STALE` | 202 | `STATUS_WATERMARK_STALE`, `VERIFICATION_UNAVAILABLE`, `PROCEDURE_NOT_CURRENT` |
| `DENY` | none | 200 | `UNTYPED_PROPOSAL`, `ACTION_NOT_IN_MANDATE`, `RECIPIENT_NOT_ALLOWED`, `DATA_SCOPE_EXCEEDED`, `BUDGET_EXCEEDED`, `FEE_LIMIT_EXCEEDED`, `MANDATE_EXPIRED`, `POLICY_EPOCH_SUPERSEDED`, `KEY_NOT_IN_KEYSET`, `TERMS_NOT_PINNED`, `TERM_CID_MISMATCH`, `UNKNOWN_CRITICAL_EXTENSION`, `GRANT_RESTRICTED`, `DELEGATION_WIDENING`, `WRITER_FENCED` |

- **API errors (problem+json, no decision):** 400 `SCHEMA_INVALID`; 401 `TOKEN_INVALID`; 403 `CAPABILITY_MISSING`; 409 `IDEMPOTENCY_KEY_REUSED`, `REVISION_CONFLICT`; 413 `PROPOSAL_TOO_LARGE`; 422 `UNSUPPORTED_APP_SCHEMA`; 429 `QUOTA_LIMIT`; 503 `VERIFICATION_UNAVAILABLE`.
- **Mesh border and ledger (problem+json):** DENY 403, conflict 409, INDETERMINATE 503 retryable. Same spellings as above, plus `MANDATE_ISSUER_NOT_COLD_ROOT`, `PRINCIPAL_MISMATCH`, `POLICY_UPDATE_NOT_COLD_ROOT`, `POLICY_EPOCH_CAS_CONFLICT` (409), `ROYALTY_NO_UTILIZATION_EVENT`, `EVIDENCE_SIGNATURE_INVALID`, `NOT_MECHANICAL`, `COORDINATE_ALREADY_SIGNED`, `EVIDENCE_EQUIVOCATED`; finding `EQUIVOCATION_PROVEN`.
- **Operation `stage`:** `DRAFT, ELIGIBLE, RESERVED, DISPATCHED, UNKNOWN, CONFIRMED, SETTLED, DENIED, EXPIRED`.
- **Markers (strict):** `unit crypto kat spine ledger broker apps boundary e2e redteam specfix stack timing`. Static boundary = `-m "boundary and not stack"`. Counter cap: 23 × 128s, 80 × 128f.
- **Test layout:**
  - `tests/conftest.py`
  - `tests/protocol/{crypto,spine,ledger,redteam}/` plus topic files
  - `tests/sdk/`, `tests/verify2/`, `tests/apps/<app_pkg>/`
  - `tests/boundary/{static,stack,canaries}/` (`test_packaging.py`, `test_imports.py`, `test_compose.py`, `test_openapi.py`; `stack/test_runtime.py`)
  - `tests/e2e/test_act{1,2,3}.py`, `test_unknown.py`, `test_demo.py`, `test_client_parity.py`
  - `tests/{protocol,e2e}/redteam/test_rt{1..6}.py`
  - `tests/fixtures/` (`contract/`, `money.v1.json`† from `tools/gen_money_fixtures.py`†)
- **Boundary check ids:** B1-B9, plus B10 offline start.

### Superseded spellings

| Grep for | Use | Source |
|---|---|---|
| `guest-node`, `host-node`, `guest-signer`, `guest-hot`, `app-guest`, `app-host`, `guest-llm`, `llm-guest` | R7 names; `app-sam`, `app-alex`; `llm-wwaaa` | A, D, J, K, P, Q |
| `ui-guest`, `ui-host`, `ui-owner`, `edge-guest`, `edge-console`, `edge-out`, `llm-out`, `ledger` network | section 4 | P, S, K3 |
| `key-ceremony`, `keygen`, `owner-cold-signer`, `volume-init`, `redteam-actors`, `ollama-gw`, `ollama` container, profiles `demo`, `redteam` | `vol-init` and `bootstrap`, `cold-device`, `redteam-actor`, `ollama-gateway` | D, P, T, K3 |
| ports 7400, 7500, 7600, 7610, 7620, 8000, 8070, 8089, 8100 | 7100, 7000, 7200, 7300, 7310, published number, none, 8084, none | A, K2, K3, P |
| `<p>-keys`, `signer-<p>-keys`, `<p>-hotkey`, `<p>-sock`, `<p>-data`, `<p>-spine`, `val<n>-*`, `val-<i>-keys`, `validator-<n>-key`, `*-db`, `seq-*`, `wt-*`, `console-data`, `cold-roots`, `cold-keys`, `cold-sock`, `cold-<owner>`, `trust`, `audit-<p>`, `*-signer-audit`, `redteam-keys`, `redteam-fixtures`, `<app>-token`, `wwaaa-data`, `openstay-data`, `nomad-data`, `ollama-models` | section 5 | D, F, P, K3 |
| `signer.sock`, `./run/signer.sock` 0600, `/run/wwaa/delegate.sock`; gids 10100, 10090; apps all 20001; harness 20002 | section 3 and 5 | brief, P, K2, K3 |
| `local-agent-api.v1.openapi.json`, `test_openapi_drift.py`, `tests/boundary/test_*.py`, `tests/boundary/runtime/`, `tests/<plane>/<ID>/`, `tests/_forge/`, `test_act4.py`, `CODEOWNERS` | sections 8-9; `OWNERS.yaml` | F, A, H, plan rule 1, I, V6 |
| `WWAA-POC/v1/<T>`, `WWAA-POC/v1/sig`, `wwaa-poc/checkpoint/v1`, `wwaa-poc/spine.*/1`, `wwaa-poc/<type>/<major>`, `WWAA-TERM-CID-v1` | `wwaa-poc/v1/<type>`; context `wwaa-poc/v1` | B, C, L, K2, brief |
| `SLH-DSA-SHAKE-128s` as a liboqs name, `eFrodoKEM`, ciphertext 9,720, liboqs 0.16.x, `python:3.12-slim-bookworm` | section 8; 0.17.0 | T, U, K3 |
| `MANDATE_ACTION_NOT_ALLOWED`, `OWNER_ONLY_ACTION` | `ACTION_NOT_IN_MANDATE` | K, Q |
| `MANDATE_RECIPIENT_NOT_ALLOWED`, `RECIPIENT_NOT_BOUND_TO_TERMS` | `RECIPIENT_NOT_ALLOWED` | K, Q |
| `DRAFT_SCHEMA_INVALID`; `DELEGATION_NOT_ATTENUATED`; `RIGHTS_DENIED`; `HEAD_CONFLICT` | `UNTYPED_PROPOSAL`; `DELEGATION_WIDENING`; `GRANT_RESTRICTED`; `REVISION_CONFLICT` | K, A, L |
| `POLICY_EPOCH_STALE`; `KEY_NOT_IN_ACTIVE_POLICY_ROOT`; `STATUS_INDETERMINATE`; `RIGHTS_INDETERMINATE` | `POLICY_EPOCH_SUPERSEDED`; `KEY_NOT_IN_KEYSET`; `STATUS_WATERMARK_STALE`; `VERIFICATION_UNAVAILABLE` | D, K |
| decision `NEEDS_APPROVAL`, `AWAITING_OWNER` | `sub_state` `NEEDS_APPROVAL` | G, L |
| `SIGN_PROMOTION`, `KEM_UNSEAL`, `PUT /handlers`, `/wwaa/handlers/`, `WWAA_REDTEAM_LEAK`, `WWAA_BIND`, `PUBLISH_LISTING`, `CHECKOUT_ATTEST`, `CLEANING_SCHEDULE_ONLY` | `SIGN_SPINE_DECISION`, `KEM_DECAPSULATE`, `GET /agent/v1/events`, none, none, profile `lan`, generic kind plus namespaced label (`openstay:<label>`), `OBSERVE` | A, D, J, K, T |
| `wwaa/protocol-base`, `wwaa/app-base`, `wwaa-poc/scenarios`, `compose.*.yml`, `compose.lan.yaml`, root `docker-compose.yml` | section 3 | I, P, S, T, K5 |
| `protocol/services/`, `scenarios/{common,runner,seed,acts_1_2,act_3,redteam_1_3,redteam_4_6}/`, `scenarios.run`, `make test-boundary-static`, `-m static` | `protocol/wwaa_services/`, `scenarios/{narrative,redteam,control}/`, `boundaries-static` | I, K4, P, F |

### CHOICES MADE

- Service directory equals its import name, `protocol/wwaa_services/`; `protocol/services/` with a `package-dir` mapping lost (I, K4-10).
- Tests sit by topic under plane folders with `boundary/{static,stack}/`; per-package folders (I, V6) and flat boundary files (H) lost.
- Ledger ports 7200 and 7300 come from P, and each UI listens on its published number; K3's 76xx and P's 8000 lost.
- Network names follow K3, and validators stay on `mesh`; P's role names, S's `edge-<ui>` and K3's separate `ledger` network lost.
- Volumes are `<service>-<purpose>` with three signer sockets in a per-volume subdirectory; P's short names (its `nomad-data` named two volumes), P's single socket and K3's audit volume lost.
- uids go by service type with one uid per app and gid 10020; P's shared 20001 and gid 10100 lost.
- Reason codes use A.3 plus K2's additions, with border refusals as 403/409/503; the K, Q, D.7 and L spellings lost.
- Make targets follow K4 section 4 and images split into `harness` and `redteam`; P's two-tier `test` and `scenarios` image lost.

### GAPS

- **Documents not read:** Reviews V1 to V5 arrived late. G, J, K, L, N, Q, V and X were searched for identifiers only.
- **Service configuration variables** are specified nowhere; the † set in section 6 is the proposed default.
- **Public-key hand-over to `bootstrap`** is undefined under R20. Default: one `<holder>-pub` volume per key holder, mounted read-only by `bootstrap`.
- **App bearer-token provisioning** is undefined now that the keygen container is gone. Default: `make setup` writes git-ignored `deploy/.env.local`, and compose passes `WWAA_APP_TOKEN` to each app and its own node.
- **Other † defaults:** ports 7310, 7900, 8085; `ui-control`; suite-id and non-wire tag spellings; the money generator file names. The `action_kind` enum beyond `DISCOVER`, `QUOTE_ACCEPT`, `PAY_HOLD`, `OBSERVE` is also open; default is to add the brief's `CONSULT_EXECUTE`, `DISPUTE_SUBMIT`, `AI_TRAINING`, `REDISTRIBUTE`.
