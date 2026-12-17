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
