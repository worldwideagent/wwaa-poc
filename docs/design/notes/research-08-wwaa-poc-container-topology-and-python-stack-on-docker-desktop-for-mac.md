# wwaa-poc: container topology and Python stack on Docker Desktop for macOS (Intel)

Nothing was run in Docker, so all runtime behaviour below comes from documentation and is untested on this machine. No injected instructions were found; the site's `llms.txt` only gives reading guidance.

## Spec anchors that constrain topology
- **Isolation is mandatory.** CLI-001: implementations "MUST isolate model-facing code, privileged brokers and keys using actual process/credential/IPC controls". The model emits an unsigned `DraftIntent` and holds no signing secrets; an "authenticated narrow IPC/API boundary" admits typed proposals; a separate signer accepts only the exact authorized action envelope [spec p.366]. Record shapes for `DraftIntent`, `mandate`, `action_intent` and `dispatch_envelope` are on [spec p.555].
- **No transport is named.** The spec never mentions Unix sockets, Docker or containers; it warns seccomp is "not a complete sandbox" [spec p.366]. The UDS and container hardening are [brief only] / [my proposal].
- **Minimal package.** "An application service, one persistent authority, an outbox worker, a signer and an existing model endpoint"; FastAPI is "a reasonable implementation option"; SQLite suits a prototype "with its single-writer and same-host WAL constraints" [spec p.351]. PostgreSQL 17 is the reference profile, SQLite an "explicitly tested" local one [spec p.502].
- **UI.** Listeners "bind only to loopback and require authentication" and validate Origin/Host [spec p.330]. The example config has `ui_bind = "127.0.0.1:7780"`, `[inference] mode = "local-only"`, `remote_fallback = false` [spec p.476].
- **JCS.** The spec's own code uses `from rfc8785 import dumps as jcs` [spec p.485]; `json.dumps(sort_keys=True)` is not JCS [spec p.93].

## 1. Unix domain socket between containers
- **Use a tmpfs-backed named volume** [my proposal]. Plain `tmpfs:` mounts cannot be shared between containers ([tmpfs docs](https://docs.docker.com/engine/storage/tmpfs/)). The local driver accepts `type=tmpfs, device=tmpfs, o=size=…,uid=…` ([volume create](https://docs.docker.com/reference/cli/docker/volume/create/)), which lives in the Linux VM with native permissions.
- **Avoid macOS bind mounts for the socket.** Current Docker docs say nothing on AF_UNIX over VirtioFS. Ownership emulation bugs remain open ([for-mac#6243](https://github.com/docker/for-mac/issues/6243), [#6734](https://github.com/docker/for-mac/issues/6734)), so mode/UID matching is unreliable there.
- **Permissions.** Linux requires write permission on the socket file to connect ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)). Without userns-remap, numeric UIDs are kernel-global, so the brief's 0600 with one shared UID works [brief only]. I recommend distinct UIDs plus a shared group and 0660 [my proposal], so the peer-credential check means something.
- **SO_PEERCRED.** Credentials are translated into the reader's namespaces ([pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html), [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)). Between sibling containers the uid/gid are real and useful; the pid comes back 0 ([LTTng report](https://lists.lttng.org/pipermail/lttng-dev/2021-April/029910.html)). Check uid only, as defence in depth.
- **Other pitfalls.** Abstract sockets do not cross network namespaces. Keep the path under 108 bytes. Unlink a stale socket before bind.
- **Signer hardening.** `network_mode: none` (mutually exclusive with `networks:`), `read_only`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `user`, `tmpfs` are all current Compose keys ([reference](https://docs.docker.com/reference/compose-file/services/)). The healthcheck runs by exec, so it works without a network.

## 2. Compose features
- **Version drift.** This machine has v5.0.2 (2026-01-21); latest is v5.8.1. v5.0.0 made Compose an SDK and removed the internal builder (builds go to Bake); v3/v4 were skipped to avoid confusion with file-format versions ([release notes](https://github.com/docker/compose/releases/tag/v5.0.0)).
- **`version:`** is obsolete and warns ([docs](https://docs.docker.com/reference/compose-file/version-and-name/)). Omit it and set `name:`.
- **Avoid top-level `jobs`**: experimental and needs an Engine extension.
- **`depends_on`** supports `service_started | service_healthy | service_completed_successfully`, plus `restart` and `required`.
- **Healthcheck timing is the main start-up trap.** The first check runs one `interval` after start unless `start_period` plus `start_interval` (Engine 25+) are set ([Dockerfile reference](https://docs.docker.com/reference/dockerfile/#healthcheck)). Use `start_interval: 300ms`.
- **Profiles.** `docker compose run <svc>` auto-activates that service's profile.
- **`up -d --wait --wait-timeout 60`.** Open bug [compose#10596](https://github.com/docker/compose/issues/10596): `--wait` exits 1 when a service nothing depends on exits 0. Keep one-shots behind profiles and use `run --rm`.
- **Internal networks.** `internal: true` gives no default route and drops traffic to other networks ([network create](https://docs.docker.com/reference/cli/docker/network/create/#internal)). Attach only `web_inspector` to a second non-internal network and publish `127.0.0.1:8080:8080`; the default publish address is 0.0.0.0 ([Desktop networking](https://docs.docker.com/desktop/features/networking/)).
- **Ollama.** `host.docker.internal` resolves on Desktop ([how-tos](https://docs.docker.com/desktop/features/networking/networking-how-tos/)). Add `extra_hosts: ["host.docker.internal=host-gateway"]` for Linux reviewers. Put it in an override file, because it requires a non-internal network on the proposer and so breaks the offline claim.

## 3. Pins (PyPI JSON, read 2026-12-17)

| Package | Version | Licence | Note |
|---|---|---|---|
| fastapi | 0.168.1 | MIT | Python ≥3.11; needs starlette ≥1.6.0 and now `opentelemetry-api` (Apache-2.0); native SSE since 0.135.0 |
| starlette | 1.10.0 | BSD-3 | |
| uvicorn | 0.58.0 | BSD-3 | Skip `[standard]` extras |
| httpx | 0.29.0 | BSD-3 | Pulls certifi (MPL-2.0) |
| pydantic / pydantic-core | 2.14.4 / 2.50.5 | MIT | cp312 manylinux wheels |
| rfc8785 | 0.1.4 (2024-09-27) | Apache-2.0 | Pure Python; raises `IntegerDomainError` beyond ±(2^53−1) |
| cbor2 | 6.3.0 | MIT | |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3 | ChaCha20-Poly1305; wheels carry ML-KEM/ML-DSA since 48.0.0; no SLH-DSA or FrodoKEM |
| liboqs-python / liboqs | 0.17.0 / 0.17.0 | MIT | Wheel has no C library |
| pytest | 9.2.0 | MIT | |
| anyio | 4.16.0 | MIT | Its pytest plugin avoids pytest-asyncio (1.5.0, Apache-2.0) |
| hypothesis | 6.177.1 | MPL-2.0 | Test-only |
| jinja2 | 3.1.6 | BSD-3 | |

- **Licences.** All are Apache-2.0-compatible as unmodified dependencies; list the two MPL-2.0 items in NOTICE.
- **JCS alternatives.** `jcs` 0.3.0 (Apache-2.0) is an option; `canonicaljson` is not RFC 8785. Encode Q64.64 values as decimal strings, as the spec does [spec p.486].
- **liboqs build.** If the library is missing, liboqs-python git-clones and cmake-builds it at import ([README](https://github.com/open-quantum-safe/liboqs-python)), which breaks offline runs. Build in a Dockerfile stage with `-DBUILD_SHARED_LIBS=ON`, set `OQS_INSTALL_PATH`, and assert `oqs.oqs_version()` at start.
- **liboqs 0.17.0 is eight days old.** The 0.16.0 / 0.16.0.2 pair is the conservative fallback.

## 4. Offline UI
- **htmx 2.0.11**: 0BSD, `dist/htmx.min.js` is 52,182 bytes (16.9 KB gzipped). The SRI I computed, `sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg`, matches htmx's docs. 4.0.2 is the `next` tag; avoid it.
- **CSS.** Hand-written CSS of about 150 lines is the most auditable [my proposal]. Pico 2.1.1 (MIT, `pico.min.css` 83,319 bytes) is the no-build alternative. A prebuilt Tailwind file needs a Node step or a large blob.
- **Live logs: poll** with `hx-trigger="every 1s"` and a cursor. SSE holds one of the browser's six per-origin connections per tab and delays shutdown. `htmx-ext-sse` 2.2.4 declares no licence in package.json; if SSE is wanted, write ten lines of `EventSource`.
- **Inspector posture.** GET-only, with a Host allow-list [spec p.330].

## 5. SQLite
- **Placement.** One database file per service on its own named volume (ext4 in the VM), never a macOS bind mount: WAL "does not work over a network filesystem" and needs shared memory ([wal.html](https://sqlite.org/wal.html)).
- **One writer connection per file.** Other services read through the owner's HTTP API, not the file. This also avoids the WAL-reset bug (two connections writing or checkpointing at once), fixed in 3.51.3; Debian trixie ships 3.46.1-7+deb13u2.
- **Settings.** `journal_mode=WAL`, `busy_timeout`, `BEGIN IMMEDIATE`, `foreign_keys=ON`, STRICT tables.
- **Append-only guard.** `BEFORE UPDATE` and `BEFORE DELETE` triggers with `RAISE(ABORT,'append-only')`. Set `recursive_triggers=ON` and never use `INSERT OR REPLACE`, since REPLACE fires delete triggers only with that pragma on. Triggers stop bugs, not an attacker with file access; the hash chain and signed checkpoints are the tamper evidence.

## 6. Speed
- **SLH-DSA has no AVX2 path.** liboqs 0.17.0 uses slhdsa-c with "CPU extension(s) used: None" ([liboqs docs](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/docs/algorithms/sig/slh_dsa.md)).
- **Estimate.** From remembered SPHINCS+ reference cycle counts, 128s signing is roughly 1.2–2.0 s and 128f roughly 0.06–0.10 s on this CPU, at or above the brief's upper bound. Ship `make bench` first.
- **Budget rules** [my proposal]:
  1. Use 128s only for cold-root delegations (cached in a keys volume) and one checkpoint per block.
  2. Run three validator containers signing in parallel and finalise at two signatures.
  3. Keep to about six blocks.
  4. Tests use 128f with session-scoped keys, plus one committed 128s vector that is verify-only.
  5. Hypothesis never signs in its inner loop: `deadline=None`, `derandomize=True`, `database=None` (the root filesystem is read-only).
- **Start and stop.** `init: true` and `stop_grace_period: 3s`, because PID 1 Python ignores SIGTERM. Use one `run --rm` per target.
- **Keep the stack warm.** `make demo` leaves the stack up; reset by run-id, not `down -v`.
- **Honesty.** The first `make build` (liboqs compile) is outside the 60 s budget; say so.

## 7. GNU Make 3.81
- **Missing features** ([NEWS](https://git.savannah.gnu.org/cgit/make.git/tree/NEWS)): `.ONESHELL`, `.RECIPEPREFIX`, `.SHELLFLAGS`, `undefine` (3.82); `!=`, `::=`, `$(file)`, `-O` (4.0); `.SHELLSTATUS` (4.2); grouped targets `&:` (4.3).
- **Consequences.** Every recipe line is its own shell: chain with `&& \`, use tabs and `:=`, and set `SHELL := /bin/bash` (3.2).
- **No parse-time `$(shell docker …)`.**
- **BSD userland.** No `timeout`, `sha256sum` or `grep -P`; `sed -i ''` differs. Keep logic inside containers.
- **Conventions.** `COMPOSE ?= docker compose`, `.PHONY` everywhere, `.DEFAULT_GOAL := help` (exists in 3.81).

## 8. Test tiers [my proposal]
- **`make test`**: one container, `network_mode: none`, `-m "not stack"`. Services run in-process through `httpx.ASGITransport`, with a real signer subprocess on a `/tmp` socket.
- **`make test-stack` and `make demo`**: the same scenario code through a transport fixture against the composed stack, plus assertions only containers can prove:
  - the signer has only `lo`;
  - the proposer has no socket;
  - a wrong uid is refused;
  - `CapEff` is 0 and `NoNewPrivs` is 1;
  - DNS and egress from `mesh` fail.

## Recommended skeleton [my proposal]
```yaml
name: wwaa-poc
x-hard: &hard
  image: wwaa-poc/app:dev
  pull_policy: never
  user: "10002:10002"
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  init: true
  stop_grace_period: 3s
  pids_limit: 128
  tmpfs: ["/tmp:size=16m"]
  environment: {PYTHONDONTWRITEBYTECODE: "1", PYTHONUNBUFFERED: "1", OQS_INSTALL_PATH: /opt/oqs}
x-hc: &hc {interval: 30s, timeout: 3s, retries: 3, start_period: 20s, start_interval: 300ms}
services:
  signer:                       # keys; no network
    <<: *hard
    image: wwaa-poc/signer:dev
    build: {context: ., target: signer}
    user: "10001:10100"
    network_mode: none
    pids_limit: 32
    volumes:
      - {type: volume, source: signer_sock, target: /run/wwaa, volume: {nocopy: true}}
      - signer_keys:/keys
    healthcheck: {<<: *hc, test: ["CMD","python","-m","signer.ping"]}
  proposer:                     # model-facing; no socket, no keys
    <<: *hard
    user: "10003:10003"
    networks: [mesh]
  wwaaa_client:                 # deterministic broker
    <<: *hard
    group_add: ["10100"]
    networks: [mesh]
    volumes:
      - client_a:/data
      - {type: volume, source: signer_sock, target: /run/wwaa, volume: {nocopy: true}}
    depends_on: {signer: {condition: service_healthy}, ledger_node: {condition: service_healthy}}
  nomad_client: {<<: *hard, networks: [mesh], volumes: ["client_b:/data"]}   # own signer instance + socket volume
  ledger_node:                  # sole writer of ledger.db; watchtower
    <<: *hard
    build: {context: ., target: app}
    networks: [mesh]
    volumes: ["ledger:/data"]
  validator_1: {<<: *hard, networks: [mesh], volumes: ["val1:/keys"]}        # likewise _2, _3
  openstay_host:   {<<: *hard, networks: [mesh], volumes: ["host:/data"]}
  turnover_oracle: {<<: *hard, networks: [mesh], volumes: ["oracle:/data"]}
  web_inspector:   {<<: *hard, networks: [mesh, edge], ports: ["127.0.0.1:8080:8080"]}
  tests: {<<: *hard, profiles: [test], network_mode: none, command: ["pytest","-q","-m","not stack","-p","no:cacheprovider"]}
  demo:  {<<: *hard, profiles: [demo], networks: [mesh], command: ["python","-m","demo.run"]}
networks: {mesh: {internal: true}, edge: {}}
volumes:
  signer_sock: {driver: local, driver_opts: {type: tmpfs, device: tmpfs, o: "size=1m,uid=10001,gid=10100,mode=0750,nosuid,nodev,noexec"}}
  signer_keys: {}
  # one plain named volume per service: client_a, client_b, ledger, val1-3, host, oracle
```
- Each HTTP service adds `healthcheck: {<<: *hc, test: [...]}`.
- The socket is 0660 and the signer accepts only peer uid 10002.
- `compose.ollama.yaml` adds a non-internal network and `extra_hosts` to `proposer`.
- Two image targets come from one Dockerfile on `python:3.12-slim` pinned by digest; the signer image omits FastAPI and httpx.

## Brief terms in the public spec
- **Present:**
  - KNC: a "working name", optional [spec p.25, 586]; "P1 boots without KNC" [spec p.351].
  - OmniRoot [spec p.242, 585].
  - DraftIntent [spec p.366, 555].
  - Active-state bundle [spec p.370, 593].
  - Adjudicator [spec p.85, 87].
  - "Active policy epoch" and field `policy_epoch` [spec p.596, 443]; the CamelCase `ActivePolicyEpoch` is absent.
  - Border bond [spec p.591].
  - `term_cid` [spec p.369].
- **Absent** (full-text search of the PDF and the site pages checked): D-183 / Decision #183 (decisions end at DEC-182 [spec p.77, 644]), VOUCH-HOLD/1.1, watchtower, "2-of-3", FrodoKEM, SLH-DSA-SHAKE-128s/128f.
- **VOUCH profiles that do exist:** VOUCH-CLEAR/1.0 [spec p.129], VOUCH-SYSTEMIC/1.0 with `carry-segment-v1` [spec p.524], VOUCH-COMMONS/1.0 [spec p.25], VOUCH-CONTINUITY/1.0 [spec p.146].

## CONFLICTS (brief versus spec)
- **Signatures.** The brief uses SLH-DSA-SHAKE-128s/128f. The spec's candidate tiers are SLH-DSA-SHAKE-256s, 256s AND ML-DSA-87, and ML-DSA-65 [spec p.442].
- **KEM.** The brief uses FrodoKEM-640-SHAKE. The spec names "an admitted ML-KEM parameter set" or PSKs [spec p.444]; ML-KEM is already in `cryptography` wheels.
- **Hash length.** The spec's candidate is SHAKE256 with 512 output bits [spec p.441]; the brief leaves length unspecified.
- **UI.** The brief has a dashboard on 8080. The spec wants loopback-only, authenticated, Origin/Host-validated [spec p.330], and its example port is 7780 [spec p.476].
- **Model endpoint.** Optional Ollama through host-gateway conflicts with the offline claim unless opt-in; the spec profile says `remote_fallback = false` [spec p.476].
- **Units.** The KNC-denominated demo must be labelled illustrative, since KNC is optional and unresolved [spec p.144, 351].

## UNVERIFIED
- Whether AF_UNIX sockets work on VirtioFS bind mounts (no current official statement).
- That a tmpfs-option local volume honours `uid/gid/mode` with `nocopy` on Docker Desktop.
- SO_PEERCRED uid behaviour under Enhanced Container Isolation.
- That containers on only an internal network cannot publish ports, cannot reach `host.docker.internal`, and get no external DNS.
- SLH-DSA timings (cycle counts from memory; no benchmark run), and 256s cost.
- Exact liboqs 0.17.0 identifiers (`SLH_DSA_PURE_SHAKE_128S/F` inferred from the documented SHA2 naming) and `OQS_MINIMAL_BUILD` tokens.
- Whether Debian's SQLite 3.46.1-7+deb13u2 backports the WAL-reset fix.
- Whether the cached `python:3.12-slim` is trixie.
- Compose 5.0.2 `--wait` attach behaviour (docs read were for main).
- Start-up seconds for about 12 containers.
- The licence of `htmx-ext-sse`.
- What `httpx2` in `fastapi[standard]` is.
