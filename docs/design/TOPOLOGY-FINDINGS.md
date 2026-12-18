# Topology findings (package 0D)

Measured on Docker Desktop for macOS. Every local image is built offline with the
legacy builder (`DOCKER_BUILDKIT=0`, `docker build --pull=false`) because BuildKit
could not open its activity log in this environment. Base images
(`wwaa-poc/protocol-base`, `protocol-svc`, `app-base`, all tagged `local`) and the
`PY_IMAGE` pin in `deploy/versions.env` are already cached locally; no build uses
the network or installs packages.

The public draft separates the signing process from the networked process (pp. 330
and 366). This file does not copy that text. Socket paths, ports, images, subnets,
the compose split and the token hand-off volumes come from the PoC brief
(`PLAN.md` Architecture, `RULINGS.md`).

---

## Round 8: Inspector origin for the guest app (`RELEASE-14`, Ruling 23)

Round 8 exposes the inspector's public origin to `wwaaa-client-app` so the guest final
receipt can render a plain navigation link (`{WWAA_INSPECTOR_ORIGIN}/blocks/M`) to the
signed ledger block (`RELEASE-14`):

- **Manifest and compose (`deploy/services.manifest.json`, `deploy/compose.apps.yml`)**:
  - Added `"WWAA_INSPECTOR_ORIGIN": "http://inspector.localhost:${WWAA_PORT_INSPECTOR:-8080}"`
    to `wwaaa-client-app.environment` and regenerated `deploy/compose.apps.yml`.
  - No network change for `wwaaa-client-app` (stays on `app-sam`, `ui-wwaaa`, `llm`):
    the receipt link is browser navigation only, never an app-to-inspector fetch.
  - No change needed for `scenario-runner`: `edge-proxy` already advertises
    `inspector.localhost` as a `harness`-network alias.
- **Manifest enforcement and tests (`tools/manifest_check.py`, `tests/boundary/topology/`)**:
  - `validate_manifest` requires `wwaaa-client-app` to declare
    `WWAA_INSPECTOR_ORIGIN=http://inspector.localhost:${WWAA_PORT_INSPECTOR:-8080}`.
  - Unit tests verify both the manifest/rendered compose env and the `edge-proxy`
    `harness` alias, and confirm `wwaaa-client-app` remains off `ui-inspector` and `mesh`.
- **Note for `PROBE` (`tools/stack_probe/html.py:228-230`)**:
  - `crawl_issues` checks every `href` (including `<a href>`) against the crawled page's
    single origin; if `boundaries-stack RULE=11` (`pages.same-origin`) crawls
    `wwaaa-client-app` after Act 1 when `/receipt` is reachable and carries `<a href="http://inspector.localhost:8080/blocks/M">`,
    it will flag the plain navigation link as a cross-origin reference unless `html.py`
    exempts `<a href>` navigation links to manifest-declared local page origins.
- **Stack verification**: Not run in this round per brief (the integrator builds images,
  starts the stack, and runs Act 1 and the stack boundary probes).

---

## Round 7: Interpolated demo hooks, `make web`, and `/demo/v1/log` smoke probe (Ruling 22)

Round 7 wires governed demo hooks through Compose so one host invocation (`make web`)
enables `bootstrap`, `ledger-sequencer`, the four agent nodes, and `scenario-runner`
together with an ephemeral per-run bearer token while plain `make up` stays hooks-off
(PLAN.md rule 14, `SERVICE-CONTRACTS.md`, and Ruling 22):

- **Compose environment interpolation (instead of a token file)**:
  - `sam-node`, `nomad-node`, `alex-node`, `maya-node`: `"WWAA_DEMO_HOOKS": "${WWAA_DEMO_HOOKS:-0}"`
    and `"WWAA_HOOKS_TOKEN": "${WWAA_HOOKS_TOKEN:-}"`.
  - `ledger-sequencer`: keeps `"WWAA_DEMO_HOOKS": "${WWAA_DEMO_HOOKS:-0}"` and adds
    `"WWAA_HOOKS_TOKEN": "${WWAA_HOOKS_TOKEN:-}"`.
  - `scenario-runner`: keeps `"WWAA_DEMO_FIXTURE_STATE": "off"` and adds
    `"WWAA_CONTROL_TOKEN": "${WWAA_HOOKS_TOKEN:-}"` plus IP-literal hook base URLs on the
    `hooks` network matching `WWAA_LEDGER_URL` (`WWAA_SEQUENCER_HOOK_URL` `.19:7900`,
    `WWAA_SAM_HOOK_URL` `.20:7900`, `WWAA_ALEX_HOOK_URL` `.22:7900`).
  - Why environment interpolation rather than a mounted token file: the Rule 14 stack probe
    (`tools/stack_probe/hooks.py`) reads `WWAA_HOOKS_TOKEN` from `ledger-sequencer`'s
    environment, and the Rule 9 runner-isolation probe (`tools/stack_probe/snippets.py`)
    flags any token file in `scenario-runner`. Host `docker inspect` visibility of this
    per-run demo token is recorded as a local demo limitation per Ruling 22; application
    bearer tokens (`WWAA_APP_TOKEN`) remain strictly file-only on per-pair `*-token`
    volumes and are banned from every service environment.
- **Manifest enforcement (`tools/manifest_check.py`)**:
  - `WWAA_HOOKS_TOKEN` is accepted only as the exact interpolation string
    `${WWAA_HOOKS_TOKEN:-}` and only on `sam-node`, `nomad-node`, `alex-node`, `maya-node`,
    and `ledger-sequencer`.
  - `WWAA_CONTROL_TOKEN` is accepted only as `${WWAA_HOOKS_TOKEN:-}` and only on
    `scenario-runner`.
  - Any literal value, non-empty default, or token key on any other service fails validation;
    `WWAA_APP_TOKEN` remains banned everywhere.
  - All four real agent nodes and `ledger-sequencer` must declare
    `WWAA_DEMO_HOOKS=${WWAA_DEMO_HOOKS:-0}` (hard-coded `"0"` or `"1"` fails).
- **`make web` target (`mk/0D.mk`)**:
  - Invokes `WWAA_DEMO_HOOKS=1 WWAA_HOOKS_TOKEN=$$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))') $(MAKE) up`.
  - Never wipes volumes and never writes the token to `.env` or into the repository.
  - Prints a notice that switching an existing hooks-off stack requires `make down VOLUMES=1`
    first, preserving `bootstrap`'s refusal when `genesis.json` already records a different
    `demo_flags.hooks_enabled` value (`protocol/wwaa_services/bootstrap/genesis.py`).
  - Plain `make up` leaves `WWAA_DEMO_HOOKS` unset (`0`) and `WWAA_HOOKS_TOKEN` empty.
- **Smoke route fix (`deploy/smoke/topo_smoke.py`)**:
  - Updated lines 1542 and 1546 to probe `/demo/v1/log` (the frozen hooks contract path)
    rather than `/hooks/v1/log`.
- **Merge-order dependency (`CTRL`)**:
  - `CTRL` (round updating `scenarios/control/__main__.py` so empty `WWAA_CONTROL_TOKEN`
    with configured hook URLs falls back to `InMemoryControlPort.for_state("off")`) must
    land before running plain `make up` against these compose files; otherwise the older
    `build_runtime_port` raises `ValueError` and leaves `scenario-runner` unhealthy.
- **Stack verification**: Not run in this round per brief (the integrator builds images and
  runs `make down VOLUMES=1 && make web`, Act 1, and `make boundaries-stack RULE=14` for
  both hooks-on and hooks-off).

---

## Round 6: Signed genesis acceptances enforced, cold-device Ruling 10 seed-audit check, `CR-0D-NODE-02`, and published-page addressing

Round 6 integrates `SIGNER` round 5 (seed-time `SIGN_GENESIS_ACCEPTANCE` signing in
`cold-device`, `CR-BOOT-06`) and `A4` (`turnover-oracle-app`) round 5 (regenerated SDK
requiring `<field>_display` strings per Ruling 17):

- **Signed genesis acceptances enforced (`ENFORCE_SIGNED_GENESIS_ACCEPTANCES = True`)**:
  `CR-BOOT-07 / CR-0D-COLD-ACCEPT-01` is resolved. `bootstrap` now completes strictly
  without any unsigned-acceptance bypass (`bootstrap-exited` `exit=0`; `bootstrap-log-ok`:
  `event=genesis_written`, `ok=True`, `unsigned_acceptances_allowed=False`, `197,906`
  bytes). `genesis-signed-acceptances` verifies via `wwaa_services.bootstrap.genesis.load`
  inside `ledger-sequencer` that `unsigned_acceptances_allowed=False`, the acceptance count
  and owners match `/etc/wwaa/seed/seed.v1.json` baked into `cold-device`, and every
  acceptance carries a verified `7,856`-byte `slh-dsa-shake-128s` signature bound to its
  `cold_root_key_id` (`count=2`, `owners=[('acoustic-lab', 1), ('hvac-coop', 1)]`).
- **Cold-device Ruling 10 audit & stats checks (`ruling10-audit-seed-only-cold`,
  `ruling10-accepted-once-cold`)**: Ruling 10 (`docs/design/RULINGS.md`, item 10) forbids
  health checks from connecting to a signer socket; it does not forbid `cold-device`'s
  seed-time acceptance signing required by strict `bootstrap`. `deploy/smoke/topo_smoke.py`
  now reads `/etc/wwaa/seed/seed.v1.json` from inside `cold-device` (never hard-coding `2`
  or owner names), captures `cold_audit.jsonl` raw bytes before and after the Ruling 10
  idle window (`198.12 s`), and enforces:
  1. Byte-for-byte equality across the idle window (`1,614` bytes,
     `sha256=6d167196744b1d4f...`, `idle_unchanged=True`).
  2. Exactly one `SIGN_GENESIS_ACCEPTANCE` line per seed-declared `royalty_acceptances`
     payee entry (`acoustic-lab`, `hvac-coop`), with `peer_uid=None`, `result="SIGNED"`,
     `code=None`, and no other line of any op.
  3. After the single allowed-peer `GET_STATS` call from `owner-console`: `audit_lines ==
     seed_count + 1` (`3`), `accepted_connections == 1`, `op_connections == 0`,
     `refused_count == 0`, `signed_count == seed_count` (`2`), `ops == {'GET_STATS': 1,
     'SIGN_GENESIS_ACCEPTANCE': 2}`, and non-zero `signatures_by_owner` matching the
     exact seed payees.
  4. Planted unit tests in `tests/boundary/topology/test_smoke_checks.py` prove that an
     extra audit line of any op (`GET_STATS`, `PEER_UID_REJECTED`, `SIGN_APPROVAL`,
     duplicate `SIGN_GENESIS_ACCEPTANCE`), a missing acceptance, an acceptance for an
     owner not declared in the seed, or any byte added during the idle window each fail.
- **Publisher page `host-page-8085` root cause (`CR-0D-NODE-02`,
  `ENFORCE_PUBLISHER_NODE_DISPLAY = False`)**: `GET http://127.0.0.1:8085/` returns HTTP
  `502` (`Node Error · Turnover Oracle`) because `turnover-oracle-app` now uses the
  regenerated SDK (Ruling 17) and calls `GET /agent/v1/balances` on `maya-node`, while
  `agent_node` does not yet populate `booked_display` and `live_display` in
  `format_account_balances` (`protocol/wwaa_services/agent_node/runtime/status.py:516`).
  Exact container log lines captured during the smoke run:
  - `turnover-oracle-app`:
    ```text
    INFO:     10.213.77.154:52400 - "GET / HTTP/1.1" 502 Bad Gateway
    ```
  - `maya-node`:
    ```text
    {"duration_ms":102.76,"event":"http_request","listener":"api","method":"GET","node_id":"maya-node","path":"/agent/v1/principal","status":200}
    {"duration_ms":2172.07,"event":"http_request","listener":"api","method":"GET","node_id":"maya-node","path":"/agent/v1/meta","status":200}
    ERROR:    Exception in ASGI application
    ...
      File "/opt/wwaa/protocol/wwaa_services/agent_node/api_contract.py", line 1510, in get_balances
        return await _invoke(backend.get_balances, caller)
      File "/opt/wwaa/protocol/wwaa_services/agent_node/runtime/engine.py", line 527, in get_balances
        balances=[BalanceEntry.model_validate(r) for r in rows],
    pydantic_core._pydantic_core.ValidationError: 2 validation errors for BalanceEntry
    booked_display
      Field required [type=missing, input_value={'account_ref': 'spendabl...poch': '0', 'live': '0'}, input_type=dict]
    live_display
      Field required [type=missing, input_value={'account_ref': 'spendabl...poch': '0', 'live': '0'}, input_type=dict]
    ```
  `deploy/smoke/topo_smoke.py` classifies `host-page-8085` as a `known-failure` behind
  `ENFORCE_PUBLISHER_NODE_DISPLAY = False` **only** when HTTP 502 is corroborated by a
  `ValidationError` for missing `*_display` fields in `maya-node`'s logs; any other failure
  remains a hard `FAIL`.
- **Unchanged switches**: `ENFORCE_LEDGER_WARM_RESTART = False` (`CR-0D-LEDGER-01`) and
  `ENFORCE_NOMAD_EMPTY_NODE_PAGE = False` (`CR-0D-NOMAD-01`) remain unchanged while their
  upstream fix rounds are in flight.

### Published pages and host-resolver behaviour

Every published page is bound on `127.0.0.1` only by `edge-proxy`. **The documented
address for every page is `http://127.0.0.1:<port>`.** The `<name>.localhost` names are a
convenience that depends on the browser's built-in `.localhost` handling and must not be
assumed to resolve via the host OS resolver.

| Service | Documented address | Browser convenience alias |
|---|---|---|
| `inspector` | `http://127.0.0.1:8080` | `http://inspector.localhost:8080` |
| `wwaaa-client-app` | `http://127.0.0.1:8081` | `http://guest.localhost:8081` |
| `openstay-host-app` | `http://127.0.0.1:8082` | `http://host.localhost:8082` |
| `nomad-client-app` | `http://127.0.0.1:8083` | `http://nomad.localhost:8083` |
| `scenario-runner` | `http://127.0.0.1:8084` | `http://control.localhost:8084` |
| `turnover-oracle-app` | `http://127.0.0.1:8085` | `http://publisher.localhost:8085` |
| `owner-console` | `http://127.0.0.1:8088` | `http://owner.localhost:8088` |

Observed macOS OS-resolver records (`socket.getaddrinfo`) in Round 6:
- Integrator smoke run (`0D.r6.smoke.log`): `host.localhost`, `nomad.localhost`, and
  `publisher.localhost` failed (`[Errno 8] nodename nor servname provided, or not known`),
  while `inspector.localhost`, `guest.localhost`, `control.localhost`, and
  `owner.localhost` resolved to `127.0.0.1`.
- Package 0D smoke run: `owner.localhost` failed (`[Errno 8] nodename nor servname
  provided, or not known`), while the other six resolved to `127.0.0.1`.

### Round 6 smoke summary (`make images`, `make images-check`, `make topo-smoke`)

- `make images`: exit 0, 10 images built offline (`wwaa-poc/signer:local` 134.1 MiB,
  `wwaa-poc/protocol:local` 157.5 MiB, apps 133.1–133.3 MiB, harness 132.7 MiB,
  edge/vol-init/stub 113.7 MiB).
- `make images-check`: exit 0 (`9 images locked, 2 planted violations caught`).
- `make topo-smoke`: exit 0, **237/237 `ok`**, **0 `FAIL`**, **8 `known-failure`** lines
  (`host-page-8083` `CR-0D-NOMAD-01`, `host-page-8085` `CR-0D-NODE-02`, and 6 warm-restart
  services blocked by `CR-0D-LEDGER-01`).
- Cold start: `87.856 s` (24 running + `vol-init` & `bootstrap` exited 0).
- Warm start (20 supported services, volumes kept): `117.116 s` (all 5 public-key files and
  all 4 app tokens unchanged).
- Idle RSS (24 running containers): `944.8 MiB`.
- Ruling 10 idle window: `198.12 s` (0 audit bytes on all 4 signers; byte-for-byte
  unchanged `1,614`-byte seed-only audit on `cold-device`).

---

## Round 5: `integ/trust` wiring (`WWAA_GENESIS_PATH`, standby `nomad-signer`, `WWAA_SEED_FILE`) & ledger warm-restart re-test

Round 5 merges `integ/trust` (Signer round 4, Bootstrap round 2, Runtime Probes round 1)
and updates `deploy/services.manifest.json`, `deploy/compose.protocol.yml`,
`tools/manifest_check.py`, `deploy/smoke/topo_smoke.py`, and the topology unit tests:

- **Signer genesis binding (Signer rounds 3 & 4)**: all four `*-signer` services
  (`sam-signer`, `nomad-signer`, `alex-signer`, `maya-signer`) now set
  `WWAA_GENESIS_PATH=/etc/wwaa/genesis/genesis.json` (reading from the existing
  read-only `genesis` volume mount).
- **Standby `nomad-signer` (Ruling 16)**: `WWAA_ACCOUNT_ID` is removed from
  `nomad-signer` because genesis names no owner account for the standby runtime.
  Enforced by `tools/manifest_check.py` and `tests/boundary/topology/`.
- **Cold-device seed input (`CR-BOOT-07`)**: `cold-device` now sets
  `WWAA_SEED_FILE=/etc/wwaa/seed/seed.v1.json`, reading the seed baked read-only
  (`0 0 0o444`) into `wwaa-poc/signer:local` (read-only rootfs, no bind mount).
- **Strict `bootstrap` default preserved**: `bootstrap` keeps strict signature
  enforcement (no `WWAA_ALLOW_UNSIGNED_ACCEPTANCES` in the manifest; forbidden by
  `tools/manifest_check.py`).
- **Offline image rebuild & content lock**: all 10 images were rebuilt via `make images`,
  refreshed via `python3 tools/image_check.py --write-lock`, and verified via
  `make images-check` (9 locked images; 0 drift; both planted boundary-rule-3
  violations caught).

### Cold-start status on `integ/trust` (`CR-BOOT-07 / CR-0D-COLD-ACCEPT-01`)

`cold-device` support for signing `initial_acceptances` from `WWAA_SEED_FILE` is being
added in parallel by the `SIGNER` package. Until it lands, `bootstrap` refuses to write
`genesis.json` under its strict default, blocking the 14 services that depend on
`bootstrap` completing:

- **Healthy from cold start (10 running + 1 exited 0, in 30.831 s)**:
  `vol-init` (`exited 0`), `sam-signer`, `nomad-signer` (standby, no
  `WWAA_ACCOUNT_ID`), `alex-signer`, `maya-signer`, `cold-device` (`WWAA_SEED_FILE`
  verified `0 0 0o444`), `validator-1`, `validator-2`, `validator-3` (real
  `production-128s` keys generated and exported, 367 B public key each),
  `nomad-verify2`, `redteam-actor`.
- **Expected refusal (1 exited 1)**: `bootstrap` (`exit=1`), gated behind
  `ENFORCE_SIGNED_GENESIS_ACCEPTANCES = False` in `deploy/smoke/topo_smoke.py`
  (`CR-BOOT-07 / CR-0D-COLD-ACCEPT-01`):
  ```text
  liboqs-python faulthandler is disabled
  {"error":"genesis.initial_acceptances.royalty-accept-1:acoustic-lab: missing cold-root signature for account 'acoustic-lab' (refusing unsigned acceptance by default)","error_type":"GenesisError","event":"genesis_error","ok":false}
  ```
- **Not started (`status=created`, downstream of `bootstrap`, 14 services)**:
  `ledger-sequencer`, `sam-node`, `alex-node`, `nomad-node`, `maya-node`,
  `owner-console`, `inspector`, `wwaaa-client-app`, `openstay-host-app`,
  `nomad-client-app`, `turnover-oracle-app`, `scenario-runner`, `watchtower`,
  `edge-proxy`.
- **Pre-bootstrap smoke checks still verified live (72/72 checks passed)**:
  egress blocked (`ENETUNREACH` 101) and DNS blocked (`-3`) on all running pre-bootstrap
  workloads; `netifs` loopback-only (`up=['lo']`, `eth=[]`, `routes=0`) on all four
  signers and `cold-device`; `cold-device` sees `/etc/wwaa/seed/seed.v1.json` as
  `0:0 0o444`; per-validator key volume isolation (`10003:10003 0o700`,
  `validator_128s.key.json` `0o600`, `validator_public_key.json` 367 B); Ruling 10
  45.01 s idle window (`audit_bytes=0` on all four signers and `cold-device`, self-UID
  refused with `REFUSED / GRANT_RESTRICTED`); warm restart of all 7 supported
  pre-bootstrap services plus `vol-init` (`warm_start_s=20.147 s`, all 5 public-key
  files byte-for-byte unchanged).

### Ledger warm-restart re-test (`CR-0D-LEDGER-01`)

Flipping `ENFORCE_LEDGER_WARM_RESTART = True` and running `make topo-smoke` against
`integ/trust` confirmed that `CR-0D-LEDGER-01` is **still open** on this branch
(`LEDGER` round 2 is not yet merged into `integ/trust`): restarting `validator-1`,
`validator-2`, and `validator-3` against existing volumes crashed in `21.418 s`
(`exit=1`):

```text
liboqs-python faulthandler is disabled
Traceback (most recent call last):
  File "<frozen runpy>", line 198, in _run_module_as_main
  File "<frozen runpy>", line 88, in _run_code
  File "/opt/wwaa/protocol/wwaa_services/ledger_node/__main__.py", line 156, in <module>
    raise SystemExit(main(sys.argv[1:]))
                     ^^^^^^^^^^^^^^^^^^
  File "/opt/wwaa/protocol/wwaa_services/ledger_node/__main__.py", line 150, in main
    return _run_validator(args)
           ^^^^^^^^^^^^^^^^^^^^
  File "/opt/wwaa/protocol/wwaa_services/ledger_node/__main__.py", line 134, in _run_validator
    service = ValidatorService(cfg)
              ^^^^^^^^^^^^^^^^^^^^^
  File "/opt/wwaa/protocol/wwaa_services/ledger_node/validator/service.py", line 90, in __init__
    self._journal = open_threadsafe_journal(config.data_dir / "replica.sqlite3")
                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/opt/wwaa/protocol/wwaa_services/ledger_node/sequencer/translation.py", line 342, in open_threadsafe_journal
    connection.executescript(SCHEMA_SQL)
sqlite3.OperationalError: table ledger_clock already exists
```

`ENFORCE_LEDGER_WARM_RESTART` was turned back to `False` and `CR-0D-LEDGER-01` remains
open.

### Cold start, warm start, idle memory, and image sizes (Round 5)

| Metric | Round 4 (full stack) | Round 5 (`integ/trust`, pre-bootstrap tier healthy) |
|---|---:|---:|
| Cold start (`down -v` then `up -d --wait`) | 102.226 s (24 running) | 30.831 s (10 running + `vol-init` exited 0; `bootstrap` refused unsigned acceptances) |
| Warm start (supported services, volumes kept) | 107.635 s (20 services) | 20.147 s (7 pre-bootstrap services + `vol-init`; keys byte-for-byte unchanged) |
| Idle RSS (10 running pre-bootstrap containers) | 926.3 MiB (24 containers) | 287.2 MiB (301,180,383 B) |
| `isolated_signer` (x4, incl. standby `nomad-signer`) | 20.8–21.5 MiB each | 25.2 MiB each (26,455,572–26,466,058 B; limit 128 MiB) |
| `cold-device` idle RSS | 19.6 MiB | 19.7 MiB (20,646,461 B; limit 128 MiB) |
| `validator-1..3` idle RSS | 52.0–52.6 MiB each | 49.5 MiB each (51,883,540 B; limit 256 MiB) |
| Ruling 10 idle audit window | 224.5 s (0 bytes) | 45.01 s (0 audit bytes on all 4 signers + `cold-device`) |

Image sizes (`make images`, offline legacy builder on `integ/trust`):
- `wwaa-poc/signer:local`: 134.1 MiB (140,572,298 B)
- `wwaa-poc/protocol:local`: 157.4 MiB (165,042,291 B)
- `wwaa-poc/app-wwaaa-client:local`: 133.2 MiB (139,704,978 B)
- `wwaa-poc/app-openstay-host:local`: 133.1 MiB (139,536,396 B)
- `wwaa-poc/app-nomad-client:local`: 133.3 MiB (139,742,742 B)
- `wwaa-poc/app-turnover-oracle:local`: 133.2 MiB (139,704,150 B)
- `wwaa-poc/harness:local`: 132.7 MiB (139,156,740 B)
- `wwaa-poc/edge:local`: 113.7 MiB (119,216,847 B)
- `wwaa-poc/vol-init:local`: 113.7 MiB (119,205,240 B)
- `wwaa-poc/stub:local`: 113.7 MiB (119,223,230 B)

---

## Round 4: All M1 services (plus M2/M3 nodes & apps) on real images and commands

Round 4 completes the switch of every Milestone 0 and Milestone 1 service — plus the M2
and M3 agent nodes and applications — to their real images and `python -m` commands in
`deploy/services.manifest.json` and the generated compose files:

- **Inspector** (`wwaa-poc/protocol:local`, `python -m wwaa_services.inspector`):
  `CR-0D-INSPECTOR-01` fixed upstream; serves `GET /healthz` (`status=ok`,
  `verification_anchors=available`, `latest_checkpoint_seq=0`), `GET /` (`Overview ·
  unofficial WWAA PoC`), `GET /blocks/0` showing the finalised genesis block (`Block 0`,
  `VERIFIED`, `production-128s`, two `7856 bytes` `slh-dsa-shake-128s` signatures,
  genesis `validator_set_digest`), and refuses `POST /` with HTTP 405 (`Allow: GET`).
- **Four agent nodes** (`sam-node`, `alex-node`, `nomad-node`, `maya-node`,
  `wwaa-poc/protocol:local`, `python -m wwaa_services.agent_node`): every variable
  `agent_node/config.py` reads is set explicitly (`WWAA_RUNTIME`, `WWAA_SERVICE`,
  `WWAA_ACCOUNT_ID`, `WWAA_APP_ID`, `WWAA_GENESIS_PATH`, `WWAA_DATA_DIR`,
  `WWAA_SIGNER_SOCK_DIR`, `WWAA_LEDGER_URL`, `WWAA_CONSOLE_ORIGIN`, `WWAA_API_BIND`,
  `WWAA_BORDER_BIND`, `WWAA_HOOKS_BIND`, `WWAA_APP_TOKEN_FILE`, `WWAA_MAX_STATUS_AGE`,
  `WWAA_DEMO_HOOKS=0`). Per `CR-NODE-05`, `tools/gen_compose.py` probes only the mesh
  listener (`:7000/healthz`) for `agent_node`, never `:7100` and never `:7900`. Demo
  hooks stay OFF with no token in any environment variable; `hooks` port `7900` returns
  HTTP 404 on every node and on `ledger-sequencer`.
- **Four applications** (`wwaaa-client-app`, `openstay-host-app`, `nomad-client-app`,
  `turnover-oracle-app`, each on its own `wwaa-poc/app-*:local` image): run in node mode
  reading their bearer token from `/run/wwaa-token/app.token` (`10002:<gid> 0o440` inside
  `0o2750`). In `make topo-smoke` (235/235 checks passing): each app's token length (43 B)
  and SHA-256 match its paired node, the token never appears in `docker inspect` (env/cmd)
  or `docker logs` of any container, unauthenticated `GET /agent/v1/health` returns 401,
  authenticated `GET /agent/v1/health` returns 200 with matching `node_id`, and each app
  cannot open TCP connections to `ledger-sequencer`, any other node, or its own node's
  border port (`7000`).
- **Scenario runner** (`wwaa-poc/harness:local`, `python -m scenarios.control`): runs
  without hook endpoints or invented tokens (`WWAA_DEMO_FIXTURE_STATE=off`), answering
  `GET /healthz` and `GET /` (`Demo Control · WWAA-PoC Harness`) on `127.0.0.1:8084`.
  Removed `redteam-actor` from `scenario-runner.depends_on` and `bootstrap.depends_on`
  so M1 start-up does not depend on any M4 service.
- **Later-milestone stubs**: `watchtower` (M4), `nomad-verify2` (M3), and
  `redteam-actor` (M4) remain on `wwaa-poc/stub:local` with explicit `stub_reason`;
  profiled M5 relays (`edge-lan`, `ollama-gateway`) stay on `wwaa-poc/edge:local`.

### Cold start, warm start, idle memory, and image sizes (Round 4)

| Metric | Round 3 | Round 4 (all M1 + M2/M3 nodes & apps real) |
|---|---:|---:|
| Cold start (`down -v` then `up -d --wait`) | 106.354 s | 102.226 s |
| Warm start (20 supported services, volumes kept) | 25.963 s (key holders) | 107.635 s (key holders, nodes, apps, console, runner, proxy) |
| Idle RSS (24 running containers, `docker stats`) | 493.9 MiB | 926.3 MiB (971,258,190 B) |
| `sam-node` / `alex-node` / `maya-node` idle RSS | ~9.5 MiB (stub) | 54.0 / 54.3 / 54.2 MiB (limit 256 MiB) |
| `nomad-node` idle RSS | ~9.5 MiB (stub) | 70.5 MiB (73,935,093 B; limit 256 MiB) |
| `inspector` idle RSS | ~9.5 MiB (stub) | 56.5 MiB (59,255,029 B; limit 192 MiB) |
| `owner-console` idle RSS | 54.2 MiB | 56.6 MiB (59,359,887 B; limit 256 MiB) |
| `ledger-sequencer` idle RSS | 55.3 MiB | 59.4 MiB (62,337,843 B; limit 256 MiB) |
| `validator-1..3` idle RSS | 48.9–49.0 MiB each | 52.0–52.6 MiB each (limit 256 MiB) |
| `wwaaa-client-app` / `openstay-host-app` idle RSS | ~9.5 MiB (stub) | 43.7 / 43.9 MiB (limit 192 MiB) |
| `nomad-client-app` / `turnover-oracle-app` idle RSS | ~9.5 MiB (stub) | 44.6 / 44.4 MiB (limit 192 MiB) |
| `scenario-runner` idle RSS | ~9.5 MiB (stub) | 39.9 MiB (41,806,725 B; limit 256 MiB) |
| `isolated_signer` (x4) / `cold-device` idle RSS | ~20.7 / 19.4 MiB | 20.8–21.5 / 19.6 MiB (limit 128 MiB) |
| Ruling 10 idle audit window | 122.83 s (0 bytes) | 224.5 s (0 audit bytes, `accepted_connections=1` on single `GET_STATS`) |

Image sizes (`make images`, offline legacy builder):
- `wwaa-poc/signer:local`: 133.7 MiB (140,189,426 B)
- `wwaa-poc/protocol:local`: 156.8 MiB (164,425,243 B)
- `wwaa-poc/app-wwaaa-client:local`: 133.2 MiB (139,702,678 B)
- `wwaa-poc/app-openstay-host:local`: 133.1 MiB (139,534,096 B)
- `wwaa-poc/app-nomad-client:local`: 133.3 MiB (139,740,442 B)
- `wwaa-poc/app-turnover-oracle:local`: 133.2 MiB (139,701,850 B)
- `wwaa-poc/harness:local`: 132.7 MiB (139,146,402 B)
- `wwaa-poc/edge:local`: 113.7 MiB (119,216,847 B)
- `wwaa-poc/vol-init:local`: 113.7 MiB (119,205,240 B)
- `wwaa-poc/stub:local`: 113.7 MiB (119,223,230 B)

### Warm-restart survival matrix (`down` keeping volumes, then `up`)

- **Survive and verified (20 services)**: `vol-init` (exited 0), `sam-signer`,
  `nomad-signer`, `alex-signer`, `maya-signer`, `cold-device` (all 5 key files
  byte-for-byte unchanged), `owner-console`, `wwaaa-client-app`, `openstay-host-app`,
  `turnover-oracle-app`, `scenario-runner`, `edge-proxy`, `nomad-verify2`,
  `redteam-actor`, `watchtower`, plus `sam-node`, `alex-node`, `nomad-node`, `maya-node`
  (reopen `node.sqlite`/`spine.sqlite`, reuse exact `app.token` SHA-256, answer
  authenticated `/agent/v1/meta` 200 OK) and `nomad-client-app` (restarts and listens on
  port 8083).
- **Known failure behind `ENFORCE_LEDGER_WARM_RESTART = False` (6 services)**:
  `validator-1`, `validator-2`, `validator-3`, `ledger-sequencer` (`CR-0D-LEDGER-01`:
  `open_threadsafe_journal` executes `SCHEMA_SQL` on existing SQLite DBs), plus
  `bootstrap` (depends on validators) and `inspector` (`/healthz` requires live
  `ledger-sequencer`).

### Round 4 findings and change requests

1. **Resolved in 0D — Docker multi-network DNS ambiguity on `WWAA_LEDGER_URL`.**
   All four agent nodes share two networks (`mesh` and `hooks`) with `ledger-sequencer`.
   Resolving `http://ledger-sequencer:7200` via Docker embedded DNS intermittently
   returned `ledger-sequencer`'s `hooks` IP (`10.213.77.19`, where port 7200 does not
   listen), causing `/agent/v1/balances` 503s. Pinning `WWAA_LEDGER_URL` on the four
   agent nodes to `http://${WWAA_SUBNET_PREFIX:-10.213.77}.6:7200` (its `mesh` address,
   matching `deploy/seed/peers.v1.json`) resolved this cleanly.
2. **`CR-0D-NOMAD-01` (package `A3`, `apps/nomad_client/nomad_client/sdk_translate.py`).**
   `principal_view()` raises `ValueError("node returned no mandate budget")` when
   `value.budgets` is empty, returning HTTP 500 on every HTML route (`GET /`,
   `GET /import`) against a fresh `nomad-node` before Act 3 rebind (while `GET /healthz`
   succeeds with HTTP 200). Recorded as a known failure behind
   `ENFORCE_NOMAD_EMPTY_NODE_PAGE = False` in `deploy/smoke/topo_smoke.py`.
3. **`CR-0D-OPENSTAY-01` (advisory, package `A1`, `apps/openstay_host/openstay_host/sdk_adapter.py`).**
   On a fresh `alex-node` with no offer published yet, `GET /` redirects to `/listings`,
   which raises `NodeAdapterError` and renders HTTP 503 (`GET /calendar` and `GET /healthz`
   return HTTP 200).
4. **`CR-0D-NODE-01` (advisory, package `NODE`, `protocol/wwaa_services/agent_node/`).**
   Synchronous `SequencerClient` HTTP calls inside `async def` handlers block the single
   shared uvicorn event loop for 6–30 s when `ledger-sequencer` is unreachable, stalling
   `/agent/v1/meta` and `/healthz`.
5. **`CR-0D-LEDGER-01` (package `LEDGER`, carried from Round 3; fix in progress).**
   `open_threadsafe_journal` executes `SCHEMA_SQL` on existing SQLite DBs on warm restart.

---

## Round 3: Real bootstrap, ledger (validators + sequencer), owner console & Ruling 10

Round 3 switches `bootstrap` (`wwaa-poc/signer:local`), `validator-1`, `validator-2`,
`validator-3`, `ledger-sequencer`, and `owner-console` (`wwaa-poc/protocol:local`) from
`wwaa-poc/stub:local` to their real Python modules via `deploy/services.manifest.json`
and `tools/gen_compose.py`, bakes `deploy/seed/{seed.v1.json,peers.v1.json}` read-only
(`0444`) under `/etc/wwaa/seed/` in `wwaa-poc/signer:local`, adds `peers.v1.json`
manifest-agreement validation in `tools/manifest_check.py`, implements Ruling 10
non-connecting health checks for all four signers and `cold-device`, and adds `make up`
and `make down` to `mk/0D.mk`. `inspector` remains on `wwaa-poc/stub:local` because of
`CR-0D-INSPECTOR-01` (below); agent nodes, the four applications, `watchtower`,
`nomad-verify2`, `redteam-actor`, and `scenario-runner` remain on the stub until their
packages merge.

### Real startup chain, Block 0 finality, and Ruling 10

- **Start order**: `vol-init` (exited 0) -> key holders (`sam-signer`, `nomad-signer`,
  `alex-signer`, `maya-signer`, `cold-device`, `validator-1..3` generating real
  `production-128s` SLH-DSA-128s keys and exporting `validator_public_key.json`) ->
  `bootstrap` (exited 0, writing a 159,665-byte `genesis.json` covering 9 accounts,
  3 validators, and 3 opening operations) -> `ledger-sequencer` finalising Block 0
  (`status=ISSUED_FINAL`, `signing_profile=production-128s`, `sequence=0`, 2 real
  `slh-dsa-shake-128s` validator signatures of 7,856 bytes each, matching genesis
  `validator_set_digest`) -> `owner-console` healthy on `http://127.0.0.1:8088`.
- **Genesis validation**: Verified inside `ledger-sequencer` using
  `wwaa_services.bootstrap.genesis.load("/etc/wwaa/genesis/genesis.json")` and checked
  that no string anywhere in the file carries a secret-key field or length.
- **Validator isolation (Plan ruling 4)**: `docker inspect` confirmed each validator
  mounts only its own `validator-N-keys` volume (`10003:10003 0o700`,
  `validator_128s.key.json` `0o600`, public export `validator_public_key.json` 367 B)
  and no other workload mounts any validator key volume. TCP probes to
  `validator-1` (`10.213.77.35:7300`) returned `tcp-fail 101` (`ENETUNREACH`) from
  `sam-node`, `inspector`, and all four application networks (`wwaaa-client-app`,
  `openstay-host-app`, `nomad-client-app`, `turnover-oracle-app`), and `tcp-ok` from
  `ledger-sequencer`. Stopping `validator-3` left `ledger-sequencer` `status=ok` and
  serving `/ledger/v1/status/sam`.
- **Owner console**: `GET http://127.0.0.1:8088/inbox` returned HTTP 200 (2,764 B HTML)
  with `Content-Security-Policy` containing `script-src 'none'` and
  `frame-ancestors 'none'`, `Referrer-Policy: same-origin`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
  `Cache-Control: no-store`.
- **Ruling 10 verified live**: Signer and cold-device health checks inspect only
  `WWAA_READY_FILE` and `stat.S_ISSOCK` on each socket path (never calling `connect()`).
  After 122.83 s idle (covering ~8 healthcheck intervals after readiness), all four
  signers and `cold-device` had 0 bytes in `audit.jsonl` / `cold_audit.jsonl`, and a
  single allowed-peer `GET_STATS` read reported `accepted_connections=1`,
  `audit_lines=1`, `op_connections=0`, `refused_count=0`.
- **Image sizes & content lock**: `make images` rebuilt all 10 offline images;
  `wwaa-poc/signer:local` is 133.6 MiB (140,114,012 B, now including `bootstrap` and
  `/etc/wwaa/seed/`), `wwaa-poc/protocol:local` is 155.9 MiB (163,499,819 B, including
  `bootstrap`, `ledger_node`, `owner_console`, `inspector`), `wwaa-poc/harness:local` is
  132.7 MiB (139,146,402 B). `make images-check` passed all 9 locked images and caught
  both planted boundary-rule-3 violations.

### Cold start and idle memory (Round 3)

| Metric | Round 1 (stubs) | Round 2 (real signers + cold) | Round 3 (+ bootstrap, ledger, console) |
|---|---:|---:|---:|
| Cold start (`down -v` then `up -d --wait`) | 60.541 s | 98.686 s | 106.354 s |
| Warm start (key holders reusing volumes) | 6.955 s | 63.153 s (full stack) | 25.963 s (key holders; ledger blocked by `CR-0D-LEDGER-01`) |
| Idle RSS (24 running containers, `docker stats`) | 237.8 MiB | 282.2 MiB | 493.9 MiB (517,923,132 B) |
| `validator-1..3` idle RSS (`ledger_node validator`) | ~9.5 MiB | ~9.5 MiB | 48.9–49.0 MiB each (limit 256 MiB) |
| `ledger-sequencer` idle RSS (`ledger_node sequencer`) | ~9.5 MiB | ~9.5 MiB | 55.3 MiB (58,007,224 B; limit 256 MiB) |
| `owner-console` idle RSS (`owner_console`) | ~9.5 MiB | ~9.5 MiB | 54.2 MiB (56,811,847 B; limit 256 MiB) |
| Per-signer idle RSS (`isolated_signer` × 4) | ~9.5 MiB | ~20.7 MiB | ~20.7 MiB each (limit 128 MiB) |
| `cold-device` idle RSS | ~9.5 MiB | ~19.4 MiB | 19.4 MiB (20,331,888 B; limit 128 MiB) |

### Round 3 issues found (change requests filed; services not patched by 0D)

1. **`CR-0D-INSPECTOR-01` (package `INSPECT`) — `inspector` crashes on startup.**
   `protocol/wwaa_services/inspector/__main__.py:58` calls
   `uvicorn.run(app, address, port, log_config=None)` positionally, raising
   `TypeError: run() takes 1 positional argument but 3 positional arguments (and 1 keyword-only argument) were given`
   in `uvicorn 0.58.0`. Additionally, `protocol/wwaa_services/inspector/anchors.py`
   reads flat top-level keys (`key_records`, `validator_set`, `execution_domain_digest`)
   rather than `bootstrap`'s `genesis.json` schema (`wwaa_services.bootstrap.genesis.load`),
   which would leave anchors degraded even after startup succeeds. `inspector` stays on
   `wwaa-poc/stub:local` with `stub_reason` in `deploy/services.manifest.json`.
2. **`CR-0D-LEDGER-01` (package `LEDGER`) — `ledger_node` crashes on warm restart against existing SQLite volumes.**
   `protocol/wwaa_services/ledger_node/sequencer/translation.py:342`
   (`open_threadsafe_journal`) unconditionally executes `SCHEMA_SQL` on
   `replica.sqlite3` and `sequencer.sqlite3`. Fresh starts (`make down VOLUMES=1` then
   `make up`) succeed cleanly and finalise Block 0, but restarting against existing
   volumes (`make down` then `make up`) fails with
   `sqlite3.OperationalError: table ledger_clock already exists`.
3. **Minor integration notes resolved in 0D deployment files:**
   - `bootstrap/pub_reader.py` skips optional actor `redteam-actor` only when its public
     directory is empty, so `deploy/stub/stub.py` omits writing a stand-in file there.
   - `hooks_contract.py` mounts zero routes when `WWAA_DEMO_HOOKS=0`, so
     `tools/gen_compose.py` excludes non-stub `hooks` listeners from `WWAA_HEALTH`.
   - `owner_console` and `inspector` validate the HTTP `Host` header against their
     public origin, so `_HTTP_HEALTH_PY` sends `Host` from `WWAA_PUBLIC_ORIGIN` when set.

---

## Round 2: Real images, real signers & cold device, app-token plumbing

Round 2 adds the final per-plane Dockerfiles under `deploy/images/`, the offline
image content lock and checker (`tools/image_check.py`,
`deploy/images/contents.lock.json`), the four app-token volumes, `.env.example`,
and switches all four isolated signers (`sam-signer`, `nomad-signer`,
`alex-signer`, `maya-signer`) and `cold-device` from `wwaa-poc/stub:local` to
`wwaa-poc/signer:local` running `python -m wwaa_services.isolated_signer` and
`python -m wwaa_services.cold_device`. Remaining services stay on
`wwaa-poc/stub:local` with a manifest `module` field so switching each future
service is a single `image` change plus `python3 tools/gen_compose.py`.

### Image sizes and content lock (`make images` & `make images-check`)

| Image | Base | Size (MiB) | Size (bytes) | Top-level project packages | `pip freeze` count | `liboqs*` files |
|---|---|---:|---:|---|---:|---:|
| `wwaa-poc/signer:local` | `protocol-base` | 133.1 | 139,523,244 | `wwaa_core`, `wwaa_ledger`, `wwaa_services` (`isolated_signer`, `cold_device` only) | 5 | 8 |
| `wwaa-poc/protocol:local` | `protocol-svc` | 154.3 | 161,844,679 | `wwaa_core`, `wwaa_ledger`, `wwaa_services`, `wwaa_verify2` | 25 | 8 |
| `wwaa-poc/app-wwaaa-client:local` | `app-base` | 133.1 | 139,538,762 | `wwaa_app_sdk`, `wwaaa_client` | 20 | 0 |
| `wwaa-poc/app-openstay-host:local` | `app-base` | 132.9 | 139,407,884 | `openstay_host`, `wwaa_app_sdk` | 20 | 0 |
| `wwaa-poc/app-nomad-client:local` | `app-base` | 133.2 | 139,677,700 | `nomad_client`, `wwaa_app_sdk` | 20 | 0 |
| `wwaa-poc/app-turnover-oracle:local` | `app-base` | 133.1 | 139,606,320 | `turnover_oracle`, `wwaa_app_sdk` | 20 | 0 |
| `wwaa-poc/harness:local` | `app-base` | 132.6 | 139,047,384 | `scenarios` (`control`, `fixtures`) | 20 | 0 |
| `wwaa-poc/edge:local` | `PY_IMAGE` | 113.7 | 119,214,705 | none | 0 | 0 |
| `wwaa-poc/vol-init:local` | `PY_IMAGE` | 113.7 | 119,205,240 | none | 0 | 0 |
| `wwaa-poc/stub:local` | `PY_IMAGE` | 113.7 | 119,220,839 | none (temporary stand-in) | 0 | 0 |

`make images-check` probes every locked image with `--network none --read-only`
and confirms:
- `wwaa-poc/signer:local` cannot import `fastapi`, `starlette`, `uvicorn`, `httpx`,
  `jinja2`, `pydantic`, any app, the SDK, `scenarios`, `wwaa_verify2`,
  `wwaa_services.agent_node`, or `wwaa_services.ledger_node`. Its `pip freeze` has
  only `cffi`, `cryptography`, `liboqs-python`, `pycparser`, `rfc8785`.
- Application and harness images cannot import `oqs`, `cryptography`, `rfc8785`,
  `wwaa_core`, `wwaa_ledger`, `wwaa_services`, `wwaa_verify2`, or any other
  application, and have zero `liboqs*` files on disk.
- `wwaa-poc/protocol:local` cannot import any application package, `wwaa_app_sdk`,
  or `scenarios`.
- Two planted boundary-rule-3 violations under
  `tests/boundary/topology/fixtures/` (`Dockerfile.bad-mixed`, copying
  `openstay_host` into `protocol:local`, and `Dockerfile.bad-app-proto`, copying
  `wwaa_core` into `app-wwaaa-client:local`) are built, caught by the same
  checker, and removed on every run.

### Real isolated signers and simulated cold device

All four signers (`sam-signer`, `nomad-signer`, `alex-signer`, `maya-signer`, uid
10001, gid 10020) and `cold-device` (uid 10006, gid 10021) started cleanly on empty
volumes, passed `wwaa_core.crypto_pq.selftest.run_selftest()`, generated real keys
on first start, wrote their ready signals (`/tmp/signer.ready`, `/tmp/cold.ready`),
and came up healthy:

- Each signer created `/var/lib/wwaa/keys/{delegate.key,adjudicator.key,kem.key,state.json,audit.jsonl}`
  (all `0o600` inside `10001:10001 0o700`) and exported only
  `/var/lib/wwaa/pub/public_keys.json` (20,086 bytes: SLH-DSA-128f delegate 32 B,
  SLH-DSA-128f adjudicator 32 B, FrodoKEM-640-SHAKE 9,616 B; no `secret_key` field
  or secret-key length).
- `cold-device` created `cold_{sam,alex,maya,acoustic-lab,hvac-coop}.key`,
  `cold_state.json`, `cold_audit.jsonl` (all `0o600` inside `10006:10006 0o700`)
  and exported only `/var/lib/wwaa/pub/cold_public_keys.json` (1,513 bytes: five
  32-byte SLH-DSA-128s public keys).
- Real daemon `SO_PEERCRED` enforcement across containers:
  - `<p>-node` (uid 10002) sending canonical `GET_PUBLIC` to `/run/wwaa/{delegate,adjudicator,kem}.sock`
    received `result=SIGNED` with `key_id` and `public_key` matching that signer's
    `public_keys.json`.
  - `<p>-signer` (uid 10001) connecting to its own socket received
    `result=REFUSED`, `code=GRANT_RESTRICTED`.
  - `owner-console` (uid 10004) sending `GET_PUBLIC` (`account_id="sam"`) to
    `/run/wwaa/cold.sock` received `result=SIGNED` matching `cold_public_keys.json`;
    `cold-device` (uid 10006) received `result=REFUSED`, `code=GRANT_RESTRICTED`.
- Key reuse across restarts: after `docker compose down` (without `-v`, preserving
  all 42 volumes) and a second `up -d --wait`, `vol-init` and `bootstrap` exited 0
  again, and all four `public_keys.json` files (20,086 B each),
  `cold_public_keys.json` (1,513 B), and `genesis.json` (82,794 B) were
  byte-for-byte unchanged.

### Application token hand-off plumbing

Four named volumes (`sam-token`, `alex-token`, `nomad-token`, `maya-token`; total
volumes now 42) are mounted read-write at `/run/wwaa-token` in each `<p>-node` and
read-only in its paired application, with `WWAA_APP_TOKEN_FILE=/run/wwaa-token/app.token`
on both sides and a dedicated supplementary group per pair (`10031`–`10034`).
In `make topo-smoke`:
- Each node saw `/run/wwaa-token` as `10002 <gid> 0o2750` and wrote its placeholder
  token file as `10002 <gid> 0o640`.
- Each application read its own `stub-token-<runtime>`, received `EROFS` (errno 30)
  attempting to write to `/run/wwaa-token`, and `docker inspect` confirmed each
  application mounted only its own `*-token` volume.

### Cold start, warm restart, and idle memory (Round 2)

| Metric | Round 1 (all stubs) | Round 2 (real signers + cold-device) |
|---|---:|---:|
| Cold start (`down -v` then `up -d --wait`) | 60.541 s | 98.686 s (65.980 s on prior run) |
| Warm start (`down` keeping volumes, then `up -d --wait`) | 6.955 s (re-wait only) | 63.153 s (full stop + restart reusing keys) |
| Idle RSS (24 running containers, `docker stats`) | 237.8 MiB (249,333,537 B) | 282.2 MiB (295,923,864 B) |
| Per-signer idle RSS (`isolated_signer` × 4) | ~9.5 MiB (stub) | ~20.7 MiB each (21,663,580 B; limit 128 MiB) |
| `cold-device` idle RSS | ~9.5 MiB (stub) | ~19.4 MiB (20,289,945 B; limit 128 MiB) |

### Things that did not behave as planned (measured on Docker Desktop)

1. **`CAP_FSETID` needed on `vol-init` for mode `2750` on app-token volumes.**
   On the first Round 2 smoke run, `vol-init` (which previously held only `CHOWN`
   and `FOWNER`) failed with `ownership did not stick on alex-token`. Linux
   silently clears the setgid bit (`S_ISGID`) on `chmod(0o2750)` when the target
   group (`10031`–`10034`) is not in the caller's group list unless `CAP_FSETID`
   is present. Setgid is needed so files written by a node (`uid 10002, primary gid
   10002`) inherit the pair's supplementary group without node code having to know
   deployment gids. Adding `FSETID` to `vol-init` (`CHOWN`, `FOWNER`, `FSETID`;
   still no `DAC_OVERRIDE`, no network, read-only rootfs) made `0o2750` stick on
   both fresh and existing volumes.
2. **Docker Desktop's `network_mode: none` kernel fallback tunnel devices.**
   Listing `/sys/class/net` inside a `network_mode: none` container on Docker
   Desktop's Linux VM returns `bonding_masters` (a sysfs file, not an interface)
   plus built-in DOWN tunnel devices (`erspan0`, `gre0`, `gretap0`, `ip6_vti0`,
   `ip6gre0`, `ip6tnl0`, `ip_vti0`, `sit0`, `tunl0`). Checking `IFF_UP` (`flags &
   0x1`), `eth*`/`veth*`/`en*` presence, and `/proc/net/route` proves that all four
   signers and `cold-device` have only `up=['lo']`, `eth=[]`, `routes=0`, while
   the positive control `sam-node` has `up=['eth0', 'eth1', 'eth2', 'lo']` and
   `routes=3`.
3. **In-container signer healthcheck side effect on Rule 10 counters/audit log.**
   Docker runs a container's `HEALTHCHECK` as the container's own UID (`10001` for
   signers, `10006` for `cold-device`), which is intentionally excluded from
   `WWAA_ALLOWED_UIDS` (`10002` / `10004`). Pinging the daemon's Unix socket using
   `IsolatedSignerClient` / `ColdDeviceClient` from the healthcheck proves the
   daemon is live and enforcing `SO_PEERCRED` (`REFUSED` / `GRANT_RESTRICTED`),
   but every 15 s probe also increments `accepted_connections`, `op_connections`,
   and `refused_count` and appends a `PEER_UID_REJECTED` line to `audit.jsonl`.
   Before M1 enforces boundary rule 10 (asserting `accepted_connections` is
   unchanged on gate `DENY` and matching audit lines 1:1 with `ALLOW`), the signer
   daemon needs either a non-counted/non-audited health check or a separate
   liveness mechanism (filed as a change request to `SIGNER`).
4. **Host `*.localhost` resolution remains intermittent on macOS.**
   In Round 2, `owner.localhost` failed on one run and `inspector.localhost` failed
   on the next (`Errno 8`). The Round 1 fallback stays in place: open host pages at
   `http://127.0.0.1:<port>`.

---

## Round 1 baseline: Questions from "Settled at the first gate (M0)"

All Round 1 checks continue to pass in Round 2 (same closed network topology,
per-address binds, loopback-only publishing on `edge-proxy`, read-only socket
mounts returning `EROFS`, internal networks failing outbound connect with errno
101 `ENETUNREACH`, `example.com` and `host.docker.internal` failing DNS with `-3`,
gateway `10.213.77.1:53` blackholing with `TimeoutError`, and `lan`/`ollama`
profiles rendered by `docker compose config` while absent from the default stack).

Per-address binds (verified again in Round 2):

| From | To | Result |
|---|---|---|
| inspector (mesh) | sam-node `10.213.77.2:7100` API | `tcp-fail 111` |
| inspector (mesh) | sam-node `10.213.77.2:7900` hooks | `tcp-fail 111` |
| inspector (mesh) | sam-node `10.213.77.2:7000` border | `tcp-ok` |
| wwaaa-client-app | sam-node `10.213.77.42:7000` border | `tcp-fail 111` |
| wwaaa-client-app | sam-node `10.213.77.42:7100` API | `tcp-ok` |
| inspector | edge-proxy on ui-inspector `10.213.77.74:8080` | `tcp-fail 111` |
| scenario-runner | edge-proxy on harness `10.213.77.122:8080` | body `inspector` |
| scenario-runner | edge-proxy on harness `10.213.77.122:8081` | body `wwaaa-client-app` |
| sam-node | validator-1 `10.213.77.35:7300` | `tcp-fail 101` |
| ledger-sequencer | validator-1 `10.213.77.35:7300` | `tcp-ok` |

## Fallbacks taken

- Health timeout is 10 s (notes said 3 s).
- Host pages are `http://127.0.0.1:<port>` (`*.localhost` is intermittent on macOS).
- `vol-init` chowns key, data, public, genesis and app-token volumes with `CHOWN`, `FOWNER` and `FSETID` (no `DAC_OVERRIDE`).
- `edge-proxy` keeps a default route because `edge` is not internal; workloads on internal networks have none.

## Fallbacks not taken

- A read-write socket mount (read-only mount returned `EROFS`).
- A ceremony one-shot beyond the network-less `bootstrap`.
- Publishing any port on `0.0.0.0`.
- Running one-shots outside Compose.
- Dropping always-on containers to save memory (idle RSS is 282.2 MiB with real signers and cold device).

## Left on the machine

`make topo-smoke` removes project `wwaa-poc` with `down -v`. The ten local
`wwaa-poc/*:local` images remain cached; `make images-check` removes its temporary
canary images before exiting. No other project's containers, images, networks or
volumes are touched.
