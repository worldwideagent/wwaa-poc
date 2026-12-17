## Appendix P - Compose topology, images, volumes and make targets

One file, `deploy/compose.yaml`, with one owner agent. Nothing below was executed (plan mode); see P.9.

### P.1 Services
Every service gets profile **H** [poc]: `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `init`, `restart: "no"`, `pull_policy: never`, tmpfs `/tmp`, non-root, no bind mounts, no docker.sock, limits per P.8.

Health is `python -S -c` (urllib to `/healthz`, or a socket connect), with `interval 30s`, `start_period 30s`, `start_interval 1s`.

| Service | Plane | Image | uid | Networks (interface: port) | Volumes | Host port | depends_on |
|---|---|---|---|---|---|---|---|
| vol-init (one-shot) | infra | edge | 0, caps CHOWN/FOWNER/DAC_OVERRIDE | none | all, rw (sets owner and mode only) | - | - |
| keygen (one-shot) | protocol | protocol | 10009, gid 10090 | none | key volumes and `genesis`, rw | - | vol-init completed |
| `<p>-signer` x4 | protocol | signer | 10001 | `network_mode: none` | `<p>-keys` ro, `<p>-sock` rw | - | keygen completed |
| validator-1..3 | protocol | protocol | 10003 | mesh:7300 | `val<n>-keys` ro, `val<n>-data` rw, `genesis` ro | - | keygen completed |
| ledger-sequencer | protocol | protocol | 10003 | mesh:7200 | `seq-data` rw, `genesis` ro, no key volume | - | validators healthy |
| `<p>-node` x4 | protocol | protocol | 10002 | mesh (`mesh0`: WWAP 7000), app-`<p>` (`app0`: Local Agent API 7100) | `<p>-sock` ro, `<p>-data` rw, `genesis` ro | - | own signer and sequencer healthy |
| watchtower | protocol | protocol | 10003 | mesh | `wt-data` rw, `genesis` ro | - | sequencer healthy |
| owner-console | protocol | protocol | 10004 | mesh, ui-owner:8090 | `cold-roots` ro, `console-data` rw, `genesis` ro | via edge | sequencer healthy |
| inspector | protocol | protocol | 10005 | mesh, ui-inspector:8080 | `genesis` ro | via edge | sequencer healthy |
| wwaaa-client-app | app | app-wwaaa-client | 20001 | app-guest (`app0`: webhook 8100), ui-guest (`ui0`: 8000), llm-guest | `wwaaa-data` | via edge | guest-node healthy |
| openstay-host-app | app | app-openstay-host | 20001 | app-host, ui-host | `openstay-data` | via edge | host-node healthy |
| nomad-client-app | app | app-nomad-client | 20001 | app-nomad, ui-nomad | `nomad-data` | via edge | nomad-node healthy |
| turnover-oracle-app | app | app-turnover-oracle | 20001 | app-maya | - | - | maya-node healthy |
| edge-proxy | edge | edge | 30001 | edge, ui-* (5) | - | 127.0.0.1:8080-8083, 8090 | five UIs healthy |
| scenario-runner [demo, redteam] | scenario | scenarios | 20002 | mesh:8070, ui-* | tmpfs | - | edge-proxy healthy |
| redteam-actors [redteam] | scenario | scenarios | 20002 | mesh | tmpfs (own keys) | - | sequencer healthy |
| edge-lan [lan] | edge | edge | 30001 | edge, ui-guest/host/nomad | - | 0.0.0.0:9081-9083 | three apps healthy |
| ollama [ollama] | app | pinned `ollama/ollama` | default | llm-guest | `ollama-models` | - | - |
| tests / stack-tests | test | test | 20002 | none / mesh and ui-* | - | - | - |

- **Count:** core is 20 long-running containers plus two one-shots; the demo profile makes 21.
- **Networks:** 12 in total. Every one except `edge` is `internal: true` with `gateway_mode_ipv4: isolated`.
- **Signer credential check [spec p.366, CLI-001]:** the socket is 0660 with group 10100, and the signer accepts only SO_PEERCRED uid 10002.
- **Interface binding:** nodes bind 7100 to `app0` only and 7000 to `mesh0` only, using Compose `interface_name`.

### P.2 Images
| Tag `wwaa-poc/...` | Stage | Build contexts | Contains | Build-time assertion |
|---|---|---|---|---|
| (stage) `oqs-build` | base plus apt cmake, ninja-build, build-essential | - | liboqs 0.17.0 built once | `ADD --checksum=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83 https://github.com/open-quantum-safe/liboqs.git#0.17.0` |
| `signer` | `signer` | `protocol/` only | liboqs.so, liboqs-python 0.17.0, `wwaa-protocol` without extras | `RUN --network=none` import and sign smoke; fastapi and httpx absent |
| `protocol` | `runtime` FROM signer | `protocol/` only | plus `wwaa-protocol[services]` and its vendored htmx | no `apps`, no `wwaa_app_sdk` |
| `app-<name>` x4 | `app` FROM shared `app-base` stage | `deploy/app/` plus named contexts `sdk`, `app=apps/<name>` | fastapi, uvicorn, jinja2, httpx, SDK, that one app | `oqs`, `wwaa_core`, `wwaa_ledger`, `cryptography` not importable; no `liboqs*` file |
| `edge` | - | `deploy/edge/` | stdlib TCP relay, about 60 lines | no wwaa code |
| `scenarios` | FROM `service:` protocol | plus `sdk`, `scenarios/` | - | no `apps/` |
| `test` | FROM scenarios | plus `apps/`, `tests/` | pytest, import-linter | used by no core service |

- **liboqs flags:** `-GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF -DOQS_MINIMAL_BUILD="KEM_frodokem_640_shake;SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f"`, then `ldconfig`.
- **Runtime algorithm names:** `SLH_DSA_PURE_SHAKE_128S`, `SLH_DSA_PURE_SHAKE_128F`, `FrodoKEM-640-SHAKE`.
- **Why the boundary holds:** BuildKit can only COPY from declared contexts, so `protocol/` is unreachable from app builds and `apps/` from protocol builds.
- **Base image:** `python:3.12-slim@sha256:<digest of the locally cached image>`, recorded in `deploy/versions.env`.
- **Lock files:** hash-pinned; the liboqs-python wheel is sha256 `1a640bdc...c131fe`.

### P.3 Offline
| Rule | Mechanism | Test |
|---|---|---|
| Network only at build | `make setup` is the only networked step; `up` uses `--no-build --pull never` | B5 |
| No runtime downloads | htmx vendored per package; `PIP_NO_INDEX=1`; liboqs-python's auto-download cannot fire (lib present, no git or cmake, no route) | `RUN --network=none` smokes; grep templates for external URLs |
| Crypto works offline | tier-1 test container runs with `network_mode: none` | `make test` |
| Stack starts with no external network | `compose.offline.yaml` sets `edge` to `internal: true` and `ports: !reset []` | B5: `up --wait` plus e2e smoke from stack-tests |
| No egress by construction | only edge containers sit on a non-internal network | B4: no default route in `/proc/net/route`; signers have only `lo` |

### P.4 Named volumes (26, plus ollama)
| Volume | Holds | Mounted by |
|---|---|---|
| `<p>-keys` x4 | hot 128f delegate, adjudicator and FrodoKEM secrets | `<p>-signer` ro (keygen rw once) |
| `<p>-sock` x4 | `signer.sock` | signer rw, node ro |
| `<p>-data` x4 | SPINE store, SPINE-BOM revisions, outbox | `<p>-node` |
| `val<n>-keys`, `val<n>-data` x3 | 128s block key; replica journal | validator-n only |
| `seq-data`, `wt-data`, `console-data` | proposals; evidence; approvals | one service each |
| `cold-roots` | four cold roots (simulated offline device) | owner-console ro |
| `genesis` | public material only | protocol services ro |
| `wwaaa-data`, `openstay-data`, `nomad-data` | app state | one app each |

No volume is shared across planes or between the two guest clients [spec p.371, CLI-024].

### P.5 Ceremony and ordering
The root step holds no secrets and the secret step holds no privilege.
1. `vol-init` sets ownership and modes.
2. `keygen` (no network, no caps) writes keys as 0440 with group 10090, plus `genesis.json`. It is idempotent: if genesis exists it exits 0, and only `make clean` regenerates.
3. Signers and validators start.
4. Sequencer starts.
5. Nodes, watchtower, console and inspector start.
6. Apps start.
7. edge-proxy starts.

All ordering uses `service_completed_successfully` or `service_healthy`.

### P.6 UI exposure decision
**Chosen: one L4 `edge-proxy`.** It is the only service with `ports:` and the only one on the non-internal `edge` network. It reaches each UI over its own two-member internal `ui-*` network.

Rejected alternatives:
- **UIs on a publishing bridge:** this gives app containers a default route and NAT egress, and lets apps reach each other directly.
- **Masquerade off on the publishing bridge:** egress prevention on Docker Desktop is undocumented.

The `lan` profile exposes only the three mobile apps on 9081-9083. The owner console and inspector are never exposed there, because remote exposure is a distinct profile [spec p.326].

### P.7 Profiles and make targets
Core is the set of services with no `profiles:` key. Profiles: `demo`, `redteam`, `ollama` (model pre-pulled by a separate networked one-shot), `lan`.

| Target | Runs |
|---|---|
| setup | preflight; `compose build` (networked); vol-init and keygen; print a sign/verify benchmark |
| up / down | `up -d --wait --wait-timeout 120 --no-build --pull never` / `down --remove-orphans` (volumes kept) |
| test | tier 1: `run --rm --no-deps tests` (no network, under 60 s); tier 2: `up` then `run --rm stack-tests` |
| demo | up with demo and redteam; `exec scenario-runner python -m scenarios.run`; exit code is the verdict |
| web | up; print the five URLs; `LAN=1` adds `lan` |
| boundaries | B1 import contracts; B2 image contents; B3 assertions on `compose config --format json` (ports only on edge, all other networks internal, signers `none`, no app on mesh, two members per `app-<p>`, each key volume has one long-running mounter); B4 runtime routes and a mesh peer refused on 7100; B5 offline start |
| logs / clean | `logs -f --tail=200 $(S)` / `down -v --rmi local` after a confirm prompt (destroys keys and ledgers) |

### P.8 Resources (estimates, unmeasured)
| Group | n | RSS each | mem_limit | cpus |
|---|---|---|---|---|
| signer | 4 | 35 MiB | 128m | 1.0 |
| node | 4 | 90 MiB | 256m | 1.0 |
| validator | 3 | 70 MiB | 192m | 1.0 |
| sequencer, watchtower, console, inspector | 4 | 70 MiB | 192m | 1.0 |
| apps | 4 | 65 MiB | 192m | 0.5 |
| edge / scenario-runner | 1 / 1 | 20 / 90 MiB | 64m / 256m | 0.25 / 2.0 |

- **Memory:** about 1.4 GiB RSS; limits sum to 3.9 GiB of the 7.7 GiB VM. Ollama adds a 3g limit.
- **Signing cost:** liboqs SLH-DSA is portable C with no AVX2. From hash counts (about 2.2M SHAKE calls) I estimate 0.7-1.5 s per 128s signature and 35-70 ms per 128f.
- **CPU limits:** never set below 1.0 on a signing container.
- **Other limits:** `pids_limit` 32-128; logs capped at 5m x 2.

### P.9 Verified and not verified
**Verified in current docs:**
- Compose: `internal`, `network_mode: none`, the `depends_on` conditions, profile semantics, `additional_contexts` including `service:`, Dockerfile outside the context, `pull_policy: never`, the `up` flags, `start_interval`, `interface_name`, `config --format json`, `!reset`.
- Engine: `--internal` means no default route, but the gateway address stays reachable unless the mode is `isolated`.
- Docker Desktop forwards published ports to the host, and 127.0.0.1 binding works.
- Dockerfile: `RUN --network=none` and `ADD --checksum` for git sources.
- liboqs 0.17.0 (2026-12-09): the algorithm names; the fix for an out-of-bounds read in SLH-DSA verification; `FrodoKEM-640-SHAKE` has meant the salted variant since 0.16.0.
- liboqs-python 0.17.0 is a pure wheel that auto-downloads liboqs if the library is missing.
- `python:3.12-slim` is currently Debian trixie.
- Spec pp. 326, 330, 366, 371, 444.

**Not verified:**
- Whether `up --wait` returns 0 with exited one-shots. Forum reports say yes when a dependant declares the condition. Fallback: run them from `setup` behind a profile.
- That published ports are ignored on internal-only containers. The docs are silent, and the design does not depend on it.
- Embedded DNS under `isolated` gateway mode.
- A Unix socket on a named volume, connected through a read-only mount, with SO_PEERCRED across containers.
- Address-pool capacity for 12 networks.
- The local Compose minor version and the cached base image digest.
- All timings and memory figures.
- Ollama.

### OPEN RISKS
- **Phase-0 smoke needed.** Every unverified item above needs a short smoke test before parallel agents build on this topology.
- **Signing latency.** About 1 s per 128s signature makes the 60 s demo depend on how many cold-root and validator signatures the acts need. The fix is fewer checkpoint blocks, not a silently weaker algorithm.
- **Secret concentration.** keygen touches every secret once, and the networked owner-console holds all four cold roots. This contradicts "one process with every secret cannot contain its own compromise" [spec p.330]. Smallest fix: a no-network cold-root sidecar and per-holder key generation.
- **UI and transport protection.** The spec requires authentication, Origin/Host validation and CSRF protection on loopback UIs [spec p.330]; the L4 proxy adds none, so each UI must implement them. Mesh and LAN traffic is plain HTTP, and the build uses classical TLS, so no end-to-end no-ECC claim is possible [spec p.444, CRY-016].
- **Pins and residual egress.** The liboqs pin is eight days old and must not float. edge-proxy keeps a default route. Container isolation is not a qualified sandbox [spec p.366].

Sources: docs.docker.com (compose-file networks, build, services, container-spec and workload-spec; compose `up` and `config`; profiles, startup-order, init-containers and jobs; engine port-publishing, bridge driver, `network create`, volumes; Dockerfile reference; Desktop networking); forums.docker.com/t/behavior-of-up-wait-changed/147699; github.com/docker/compose/issues/11774; github.com/open-quantum-safe/liboqs (0.16.0 and 0.17.0 releases, CONFIGURE.md, slh_dsa.md); github.com/open-quantum-safe/liboqs-python; pypi.org/project/liboqs-python.
