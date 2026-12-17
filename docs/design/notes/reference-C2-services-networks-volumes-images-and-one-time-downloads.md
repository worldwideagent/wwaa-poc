## Reference C2 - Services, networks, volumes, images and one-time downloads

Nothing below has been run here. **[S]** = documented but untested on this machine: a foundation-gate smoke test (C2.8). Names, uids, ports and static addresses live in `deploy/services.manifest.yaml`, tested against `docker compose config`.

- **Every service:** `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `init`, `pull_policy: never`, non-root, tmpfs `/tmp`, `mem_limit`, `pids_limit`, `stop_grace_period: 2s`; no bind mount, no `docker.sock`; each listener binds one static address, never `0.0.0.0` [S].
- **Health:** `interval 15s, timeout 3s, retries 4, start_period 30s, start_interval 1s` [S]; `python -S -c` probe: http = GET `/healthz` on the bound address; sock = AF_UNIX connect and ping.
- **Default stack:** 24 running, 2 one-shots; memory limits sum to 4.3 GiB (unmeasured).

### C2.1 Services

`<p>` = sam, nomad, alex, maya. C = `service_completed_successfully`; H = `service_healthy`; → = outbound only, no listener.

| Service | Plane | Image | uid (+gid) | Networks: listener | Volumes | depends_on | Health |
|---|---|---|---|---|---|---|---|
| `vol-init` (one-shot) | deployment | edge | 0 + CHOWN, FOWNER | none | all except `*-keys`, rw | - | exit 0 |
| `<p>-signer` ×4 | protocol | signer | 10001 | none | `<p>-keys`, `<p>-sock`, `<p>-pub` rw; `genesis` ro | vol-init C | sock |
| `cold-device` | protocol | signer | 10006 | none | `cold-keys`, `cold-sock`, `cold-pub` rw | vol-init C | sock |
| `validator-1..3` | protocol | protocol | 10003 | ledger: 7300 | `val<n>-keys`, `-data`, `-pub` rw; `genesis` ro | vol-init C | http |
| `nomad-verify2` (from M3) | protocol | verify2 | 10007 | none | `verify2-sock` rw; `genesis` ro | vol-init C | sock |
| `bootstrap` (one-shot) | protocol | signer | 10008 | none | nine `*-pub` ro; `genesis` rw | every key holder H | exit 0 |
| `ledger-sequencer` | protocol | protocol | 10003 | mesh: 7200; ledger →; hooks: 7900 | `seq-data` rw; `genesis` ro; no key | bootstrap C, validators H | http |
| `<p>-node` ×4 | protocol | protocol | 10002 +10020 (nomad +10022) | mesh: WWAP 7000; app-`<p>`: Local Agent API 7100; hooks: 7900 | `<p>-node-data`, `<p>-token` rw; `<p>-sock`, `genesis` ro; nomad: `verify2-sock` ro | own signer H, sequencer H; nomad: verify2 H | http, both |
| `watchtower` | protocol | protocol | 10003 | mesh: 7400 | `wt-data` rw; `genesis` ro; no key | sequencer H | http |
| `owner-console` | protocol | protocol | 10004 +10021 | mesh →; ui-owner: 8090 | `console-data` rw; `cold-sock`, `genesis` ro; no key | cold-device H, sequencer H | http |
| `inspector` | protocol | protocol | 10005 | mesh →; ui-inspector: 8080 (GET only) | `genesis` ro | sequencer H | http |
| `wwaaa-client-app`, `openstay-host-app`, `nomad-client-app` | app | `app-<name>` | 20001, 20002, 20003 | app-sam, -alex, -nomad →; ui-wwaaa, -openstay, -nomad: 8000; first also llm → | `<app>-app-data` rw; `sam-`, `alex-`, `nomad-token` ro | own node H | http |
| `turnover-oracle-app` | app | app-turnover-oracle | 20004 | app-maya →; loopback 8000 for health | `maya-token` ro | maya-node H | http |
| `redteam-actor` | harness | redteam | 30003 | mesh →; harness: 7700 | `redteam-keys`, `redteam-pub` rw; `genesis` ro | vol-init C | http |
| `scenario-runner` | harness | harness | 30002 | ui-control: 8084; harness →; hooks → | none | sequencer H, redteam-actor H | http |
| `edge-proxy` | deployment | edge | 30001 | edge, harness: 8080-8084, 8090; six ui-* → | none | six UIs H | tcp |
| `edge-lan` [lan] | deployment | edge | 30005 | edge: 9081-9083 → edge-proxy 8081-8083 | none | edge-proxy H | tcp |
| `ollama-gateway` [ollama] | deployment | edge | 30004 | llm: 11434 as `ollama-gateway.internal`; llm-out → `host.docker.internal:11434` only | none | - | tcp |
| `tests` / `stack-tests` [test] | harness | test / stack-test | 30009 | none / harness, hooks | none | one-off | - |

- **Published ports:** `edge-proxy` only, on 127.0.0.1: 8080 inspector, 8081 guest app, 8082 host app, 8083 nomad app, 8084 demo control page, 8090 owner console. `edge-lan`: 0.0.0.0:9081-9083. No other `ports:`.
- **Sockets:** directory 2750, socket 0660; gid 10020 hot, 10021 cold, 10022 verify2. Signers and verify2 accept peer uid 10002 only; cold-device 10004 only [S].
- No app listens on its app network (R10). The exit-drill stop is a host-side make target.

### C2.2 Networks

Prefix `${WWAA_NET:-10.213.77}`; `enable_ipv6: false`; isolated gateway mode on internal networks [S]. Signers, cold-device and nomad-verify2 use `network_mode: none`.

| Network | Internal | Subnet | Members |
|---|---|---|---|
| `mesh` | yes | .0/28 | four nodes, sequencer, watchtower, owner-console, inspector, redteam-actor |
| `hooks` (env-gated demo hooks) | yes | .16/28 | scenario-runner, sequencer, four nodes |
| `ledger` | yes | .32/29 | sequencer, three validators |
| `app-sam`, `-nomad`, `-alex`, `-maya` | yes | .40, .48, .56, .64 /29 | one node, its one app |
| `ui-inspector`, `-wwaaa`, `-openstay`, `-nomad`, `-control`, `-owner` | yes | .72 to .112 in order, /29 each | edge-proxy, one UI |
| `harness` | yes | .120/29 | edge-proxy, scenario-runner, redteam-actor |
| `llm` | yes | .128/29 | wwaaa-client-app (+ ollama-gateway) |
| `edge` | **no** | .136/29 | edge-proxy (+ edge-lan) |
| `llm-out` (profile `ollama` only) | **no** | .144/29 | ollama-gateway |

### C2.3 Volumes (42, plain named; none on a macOS bind mount)

| Volume | Holds | Mounted by |
|---|---|---|
| `<p>-keys` ×4 | hot delegate and adjudicator keys (128f), FrodoKEM secret, audit log | own signer rw only |
| `<p>-sock` ×4 | `delegate.sock`, `adjudicator.sock`, `kem.sock` | signer rw, own node ro |
| `cold-keys` | all demo owners' cold roots (128s); labelled simplification | cold-device rw only |
| `cold-sock` | cold-device socket | cold-device rw, owner-console ro |
| `val<n>-keys` ×3 | block key (128s) | validator-n rw only |
| `val<n>-data` ×3 | replica journal; sequence-to-digest record | validator-n rw |
| `redteam-keys` | attacker keys, staged leaked delegate | redteam-actor rw only |
| `*-pub` ×9 (signers, validators, cold, redteam) | public keys only | holder rw, bootstrap ro |
| `genesis` | public keys, validator-set digest, threshold, epoch-1 policy state | bootstrap rw; signers, verify2, redteam-actor, networked protocol services ro |
| `<p>-node-data` ×4 | SPINE and SPINE-BOM store, outbox, replay table | own node rw |
| `<p>-token` ×4 | app bearer token (node keeps digest and capabilities) | node rw, its app ro: the only cross-plane volume |
| `verify2-sock` | verifier socket | nomad-verify2 rw, nomad-node ro |
| `seq-data`, `wt-data`, `console-data` | journal; evidence; approvals | one service each, rw |
| `wwaaa-app-data`, `openstay-app-data`, `nomad-app-data` | app state | that app rw |

### C2.4 Images

Tags `wwaa-poc/<name>`; base `python:3.12-slim-trixie@sha256:<digest in deploy/versions.env>`; named build contexts, so a build copies only from its own plane [S]; assertions run under `RUN --network=none`.

| Image | Built from | Must contain | Must not contain | Build-time assertion |
|---|---|---|---|---|
| stage `oqs-build` | base + apt toolchain | liboqs 0.17.0 shared library, minimal build of the three mechanisms, `OQS_USE_OPENSSL=OFF` | - | source commit equals pin |
| `signer` (protocol base) | base, `/opt/oqs`, `protocol/` | liboqs, liboqs-python, cryptography, rfc8785, `wwaa-protocol` without extras | fastapi, uvicorn, httpx, git, cmake, compilers, apps, SDK | version 0.17.0; three mechanism names; exact key, signature and ciphertext lengths; sign/verify and KEM round trips |
| `protocol` | FROM signer | services extras: fastapi, uvicorn, httpx, jinja2; htmx copy | apps, SDK, scenarios | forbidden imports fail |
| `verify2` | base, `protocol/wwaa_verify2`, import verifier | standard library only | liboqs, `wwaa_core`, any pip package | `import oqs` fails |
| `app-<name>` ×4 | `app-base` stage; contexts `sdk`, `apps/<name>` | fastapi, uvicorn, jinja2, httpx, pydantic, python-multipart, SDK, one app, htmx copy | `oqs`, cryptography, rfc8785, protocol packages, other apps, `liboqs*` files | forbidden imports fail; no `liboqs*` on disk |
| `edge` | base, `deploy/edge/` | standard-library TCP relay, vol-init script | any pip or project package | none installed |
| `harness` | base; `scenarios/narrative`, `scenarios/control` | httpx, fastapi, uvicorn, jinja2 | `oqs`, protocol packages, apps, SDK | forbidden imports fail |
| `redteam` | FROM signer; `scenarios/redteam` | httpx, own key generation | apps, SDK, narrative code | forbidden imports fail |

- Test images, deployed nowhere: `test` (FROM protocol plus SDK, apps, scenarios, tests; pytest, hypothesis, import-linter, ruff; no network), `stack-test` (FROM harness plus pytest), `app-test-<name>` (FROM its app image plus pytest, R18).
- Every liboqs-carrying service repeats the self-test at start-up and exits non-zero on failure.

### C2.5 Compose split (one owner agent)

- `deploy/compose.yaml`: `name: wwaa-poc`; `include` of the three plane files [S]; every network and volume; `vol-init`, `edge-proxy`, `edge-lan` [lan], `ollama-gateway` [ollama].
- `deploy/compose.protocol.yaml`: signers, cold-device, validators, nomad-verify2, bootstrap, sequencer, nodes, watchtower, owner-console, inspector.
- `deploy/compose.apps.yaml`: the four apps.
- `deploy/compose.harness.yaml`: scenario-runner, redteam-actor; `tests`, `stack-tests` [test].
- `deploy/compose.offline.yaml`: test-only override (`edge` internal, no ports).
- Run: `up -d --wait --no-build --pull never` [S], then `compose run --rm stack-tests` (R32).

### C2.6 Start-up order

1. `vol-init`.
2. In parallel: four signers, three validators, cold-device, redteam-actor, nomad-verify2. First start generates keys in place and writes public keys to the holder's `-pub` volume. Healthy = keys present, listener up; signers refuse to sign until genesis exists.
3. `bootstrap` writes `genesis.json` once; later runs are no-ops; a public-key mismatch fails (`make clean`).
4. `ledger-sequencer`; validators sign the genesis block off-stage.
5. Nodes (each mints its app token), watchtower, owner-console, inspector, scenario-runner.
6. Apps.
7. `edge-proxy`: an open port means a ready UI.

### C2.7 Downloaded once by `make setup`

Versions are as recorded by the research reports on 2026-12-17; re-check them when the lock files are generated.

| Item | Version or digest | Licence |
|---|---|---|
| Base image `python:3.12-slim-trixie` | digest resolved at first setup, then pinned | PSF-2.0; Debian packages under their own |
| apt, build stage only: build-essential, cmake, ninja-build | trixie versions, logged | GPL-3.0 with runtime exception, BSD-3-Clause, Apache-2.0; not in runtime images |
| liboqs source | 0.17.0, commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83` | MIT plus bundled notices |
| liboqs-python | 0.17.0, wheel sha256 `1a640bdc77ebd8a8bf164b01e4412a19c1a1edaf8011213a5278444031c131fe` | MIT |
| cryptography | 51.0.1, wheel sha256 `da039a0be9bf0d9f45d9993dc73335791f254049fb0acedf83b8af86d6dd99d4` | Apache-2.0 OR BSD-3-Clause |
| rfc8785 | 0.1.4 | Apache-2.0 |
| fastapi; starlette; uvicorn; httpx; pydantic, pydantic-core; jinja2; anyio | 0.168.1; 1.10.0; 0.58.0; 0.29.0; 2.14.4, 2.50.5; 3.1.6; 4.16.0 | MIT; BSD-3; BSD-3; BSD-3; MIT; BSD-3; MIT |
| python-multipart, opentelemetry-api, transitive closure (certifi, h11, httpcore, idna, click, markupsafe, typing-extensions, cffi, others) | hash-pinned lock files | Apache-2.0, MIT or BSD; certifi MPL-2.0 |
| Test only: pytest; hypothesis; import-linter; ruff | 9.2.0; 6.177.1; 2.18; lock | MIT; MPL-2.0; BSD-2-Clause; MIT |
| Build backend (setuptools) | lock | MIT |
| htmx `dist/htmx.min.js` | 2.0.11, 52,182 bytes, `sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg`; then committed, one copy per UI package | 0BSD |
| NIST ACVP `SLH-DSA-sigVer-FIPS205/internalProjection.json` | ACVP-Server tag v1.1.0.42; 30.7 MB fetched; 28-case 128s/128f subset committed with its sha256 | NIST public-domain notice (confirm at M0) |
| RFC 8785 sample vectors | RFC text | IETF Trust, Revised BSD |

Nothing is downloaded after setup: `up` never builds or pulls; `PIP_NO_INDEX=1`; no git, cmake or compiler in a runtime image; no external URL in a template; no workload container has a route out. Profile `ollama` uses the Ollama and model already on the Mac.

### C2.8 Foundation-gate smoke tests [S]

1. Build: `ADD --checksum=<commit>` for a git source on the built-in Dockerfile frontend (fallback: `git clone` plus `rev-parse` check); liboqs minimal build; `import oqs` with no network, git or cmake; named contexts isolate planes.
2. `make bench` in the image: 128s, 128f, FrodoKEM (every timing so far is an estimate).
3. Socket on a named volume across containers: connect through a read-only mount, 0660 with `group_add`, `SO_PEERCRED` uid, wrong uid refused.
4. Ownership: vol-init with only CHOWN and FOWNER, re-runnable; `*-keys` owned through the image mountpoint (fallback: a setup-only init while those volumes are empty).
5. `up -d --wait` exits 0 with two finished one-shots (Compose 5.0.2); holders healthy before genesis exists; `network_mode: none` with an exec probe; `start_interval` honoured.
6. `include` with cross-file `depends_on` and parent-declared networks and volumes (fallback: several `-f` files).
7. Sixteen explicit small subnets: no clash with other Docker networks or a VPN; static addresses on multi-homed services; room for a one-off test container.
8. Internal networks on Docker Desktop: no route out, no external DNS, host unreachable, names resolve; isolated gateway mode (fallback: plain `internal`).
9. Per-address binding: 7100 refused from mesh, 7000 from an app network; edge-proxy silent on ui-* addresses; console and inspector silent on mesh.
10. Loopback publishing from a container on one external and seven internal networks; offline start with `edge` internal.
11. Read-only root with SQLite WAL on a named volume; cold-start time and memory for 24 containers in the 7.7 GiB VM.
12. ACVP JSON layout and subset extraction.
13. Outside M0: `lan` exposes only the three apps; `ollama-gateway` reaches a loopback-bound host Ollama and nothing else.

### CHOICES MADE

- Validators on a `ledger` network shared only with the sequencer (K3); validators on mesh lost (P).
- Listeners bind static addresses on explicit subnets (T, K3); Compose `interface_name` lost (P).
- Ports 7200, 7300 and in-container app port 8000 (P); K3's 7400-7620 and 8081-8083 lost.
- `python -S -c` health probe (P, T); bash `/dev/tcp` and `test -S` lost (N, K3).
- Key volumes owned through the image mountpoint, so vol-init never mounts one (K3); vol-init on every volume lost (T, P).
- Inspector reads signer audit data through the node; audit volumes mounted in the inspector lost (K3).
- Scripted users go through edge-proxy on `harness`, demo hooks on `hooks`, edge-lan chains through edge-proxy (K3); runner and edge-lan on mesh and ui-* lost (P).
- Trixie base (P), app uids 20001-20004 (F, K3), gid 10020 (D, K3), no FrodoKEM vector download (H); bookworm (K3, research), one app uid and gid 10100 (P), `.rsp` check (research) lost.

### GAPS

- Not visible: Reviews V1 to V6 (journal empty), Audit K4 (absent). Everything else named was read.
- R20 does not say how public keys reach bootstrap or how a signer pins the cold-root anchor. Default: per-holder `-pub` volumes and `genesis` read-only in signers, both public only; signers then have four mounts, not two.
- App-token provisioning after R20. Default: each node mints its app token into `<p>-token`, the one declared cross-plane volume.
- The staged leaked delegate after R20. Default: redteam-actor generates it and bootstrap enrols its public key, labelled demo-only; genesis then depends on a harness container.
- Unrecorded pins: base-image digest, apt versions, transitive Python packages, python-multipart, ruff, build backend. Default: resolve once at M0 into committed lock files and `deploy/versions.env`.
