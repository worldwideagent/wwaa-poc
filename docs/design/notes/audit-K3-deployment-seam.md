## Audit K3 - Deployment seam

Not visible at the final look: Appendix P and Review T, so R8 is unchecked against any Docker review. Nothing was run. Three behaviours the rulings rely on are untested here: volume ownership copied from the image mountpoint, connecting over a read-only socket mount, and publishing ports from a container that also sits on internal networks.

### 1. Contradictions

| ID | Where | Contradiction | Ruling (basis) | Change |
|---|---|---|---|---|
| K3-01 | J, K, S, Q.4, D.2, research vs R7 | `guest-node`, `host-node`, `guest-signer`, `guest-llm`; underscore names | R7, hyphens only; `ledger-sequencer`, `validator-1..3`, `watchtower` (F.3) | J, K, S, Q.4, D.2 |
| K3-02 | brief R-017, checklist C-2, research vs F.4, D.3, M.2 | one `signer.sock` 0600 on a shared uid vs three sockets 0660 and uids by service type; gid 10020 vs 10100; tmpfs `nocopy` volume vs plain | F.4 uids as below. `/run/wwaa/{delegate,adjudicator,kem}.sock`, 0660, directory 2750 `10001:10020`, peer uid 10002 only (R6; user 3 over brief; new POC-DEC row). Plain named volume owned through the image mountpoint | C-2, R-017, E, research |
| K3-03 | D.2 vs D.1, F.4, M.5, N.4, K.4 | ceremony writes every key and copies Sam's hot key for RT3, vs "sole mount", "generated in place", a separate seed, K_leak as its own delegate | one non-root, network-less one-shot `key-ceremony` (also N's seed) writes keys, genesis B0, policy roots, app tokens and K_leak (`redteam-keys`). No key leaves a signer (K.4). "Sole mount" becomes "one long-running holder plus key-ceremony" (user 5; see Q1) | D.1, D.2, F.4, M.1, M.5, N.4, H test_compose |
| K3-04 | D.8, F.4, D.1 vs M.5, U-14 | cold roots inside networked `owner-console` under a second uid, which a non-root container without capabilities cannot do | separate network-less `owner-cold-signer`; one `cold-keys` volume (user 3) | D.1, D.8, F.4, I |
| K3-05 | D.1, B vs C.5, M.3, J | sequencer and watchtower keys vs "keyless sequencer" | keyless (C.5, M.3; R3); drop `seq-keys`, `wt-keys` | D.1, B, K.5 |
| K3-06 | research, F.3, M.5, H, S-02, N.4, C-4 vs R8, G.1, Q.4 | `edge` bridges with egress; only the inspector published; Ollama through an egress network on the app | R8, G.1 (user 2), Q.4. New hole: the proxy must listen only on its `edge-out` and `harness` addresses, else an app reaches the console via `edge-proxy:8090` | F.3, M.3 row 2, M.5, H, N.4, C-4 |
| K3-07 | research, C-15, K.0, G.5, M.2 vs H, S-06, S-16, Q.1 | proposer container on mesh; one runner on mesh carrying `wwaa_core`; inspector POSTs drills | no proposer container. `scenario-runner` (HTTP to UIs through the proxy, no `wwaa_core`) plus `redteam-actor` (mesh, own keys). Inspector GET-only; drills post to the runner's origin, 8089. Demo hooks listen only on `hooks`. Act 3 stop is host-side `docker compose stop` (user 3) | K.0, C-15, G.5, M.2 |
| K3-08 | research, I vs F B3, S-05, S-18, X | one image with everything; one compose file; 19 containers; no owner for proxy, ceremony, cold signer, `nomad-verify2` | images below on `python:3.12-slim-bookworm@sha256`. D1 owns `deploy/compose.yaml` (includes protocol, apps, harness files) and `deploy/edge/`; P8 owns ceremony and cold-signer entrypoints; 0B's `services.manifest.yaml` is the tested source of names, uids, ports, addresses | I |
| K3-09 | A.1 vs F intro, M.5 | "file-mounted" app token vs no shared volume, no bind mount | ceremony mints `<app>-token`, read-only in the app, digest in `trust`; planes share only `app-<p>` networks | A.1, F |

### 2. Services

- **All services:** read-only root, `cap_drop: ALL`, no-new-privileges, `mem_limit`; images are `wwaa-poc/<name>`; `<p>` = sam, nomad, alex, maya.
- **Groups:** 10020 hot sockets, 10021 cold socket, 10090 ceremony hand-over.
- **Health:** follows N.4, not the research timings. `sock` = `test -S`; `tcp` = bash `/dev/tcp` on the bound address, not loopback.
- **Ports:** those other than 7400 and G.1's are my proposal.

| Service | Plane | Image | uid (+gid) | Networks | Volumes | Port | Health |
|---|---|---|---|---|---|---|---|
| `key-ceremony`, one-shot | protocol | signer | 10009:10090 | none | all `*-keys`, `*-token`, `trust` rw | - | exits 0 |
| `<p>-signer` ×4 | protocol | signer | 10001 +10090 | none | `<p>-signer-keys`, `-sock`, `-audit` rw | - | sock |
| `owner-cold-signer` | protocol | signer | 10006 +10090 | none | `cold-keys` ro, `cold-sock` rw | - | sock |
| `nomad-verify2` (X, if adopted) | protocol | verify2 | 10007 | none | `nomad-verify2-sock` rw | - | sock |
| `<p>-node` ×4 | protocol | protocol | 10002 +10020 | `mesh`, `app-<p>`, demo `hooks` | `<p>-node-data` rw; `<p>-signer-sock`, `trust` ro | 7400 app side, 7500 mesh | tcp |
| `validator-1..3` | protocol | protocol | 10003 +10090 | `ledger` | `validator-<n>-keys` ro, `-db` rw, `trust` ro | 7610 | tcp |
| `ledger-sequencer` | protocol | protocol | 10003 | `mesh`, `ledger`, demo `hooks` | `sequencer-db` rw, `trust` ro | 7600 | tcp |
| `watchtower` | protocol | protocol | 10003 | `mesh` | `trust` ro | 7620 | tcp |
| `owner-console` | protocol | protocol | 10004 +10021 | `mesh`, `ui-console` | `cold-sock`, `trust` ro | 8090 | tcp |
| `inspector` | protocol | protocol | 10005 | `mesh`, `ui-inspector` | four `-audit`, `trust` ro | 8080 | tcp |
| `wwaaa-client-app`, `openstay-host-app`, `nomad-client-app`, `turnover-oracle-app` | application | `app-<name>`, one each | 20001 to 20004 | `app-sam`, `-alex`, `-nomad`, `-maya`; `ui-wwaaa`, `-openstay`, `-nomad`, none; first also `llm-wwaaa` | `<app>-data` rw, `<app>-token` ro | 8081, 8082, 8083; 8084 unpublished | tcp |
| `edge-proxy` | deployment-only | edge (stdlib TCP forwarder) | 30001 | `edge-out`, every `ui-*`, `harness` | none | publishes `127.0.0.1:8080-8083,8090`, demo 8089 | tcp |
| `scenario-runner`, profile demo | deployment-only | harness | 30002 | `harness`, `hooks` | none | 8089 | tcp |
| `redteam-actor`, profile demo | deployment-only | redteam | 30003 +10090 | `mesh`, `harness` | `redteam-keys`, `trust` ro | 7700 | tcp |
| `ollama-gateway`, profile ollama | deployment-only | edge | 30004 | `llm-wwaaa`, `llm-out` | none | 11434 | tcp |

### 3. Volumes and networks

36 plain named volumes, none shared across planes:
- `<p>-signer-keys`, `-sock`, `-audit` (×4 each)
- `cold-keys`, `cold-sock`
- `validator-<n>-keys`, `-db` (×3 each); `sequencer-db`
- `<p>-node-data` ×4
- `nomad-verify2-sock` (also mounted in nomad-node)
- `redteam-keys`
- `<app>-data`, `<app>-token` (×4 each)
- `trust`

16 networks would strain the default address pool beside other projects. Pin subnets in `10.213.77.0/24` (one overridable prefix) with static addresses; that also lets each listener bind one interface (S-01). All are `internal` except the last row.

| Network | Members | Subnet |
|---|---|---|
| `mesh` | nodes, sequencer, watchtower, console, inspector, actor | .0/28 |
| `ledger` | sequencer, validators | .16/29 |
| `app-sam`, `-nomad`, `-alex`, `-maya` | one node, its app | .24 to .48, /29 each |
| `ui-wwaaa`, `-openstay`, `-nomad`, `-console`, `-inspector` | edge-proxy, one UI | .56 to .88, /29 each |
| `harness` | runner, actor, edge-proxy | .96/29 |
| `hooks` | runner, sequencer, nodes | .112/28 |
| `llm-wwaaa` | client app, gateway | .128/29 |
| `edge-out`; `llm-out` | edge-proxy only; gateway only | .136/29; .144/29 |

### 4. Start-up order (`up -d --wait`, gates are `service_healthy`)

1. `key-ceremony`: a no-op once `trust/genesis.json` exists; the rest wait on its successful exit.
2. Signers, `owner-cold-signer`, `nomad-verify2`, validators.
3. `ledger-sequencer`.
4. Nodes, `watchtower`.
5. `owner-console`, `inspector`, apps.
6. `edge-proxy`, after all UIs: an open port means a ready UI.
7. Demo profile: `redteam-actor`, `scenario-runner`.

The 60 s target covers the warm narrative only (N.4 over I's open risk).

### 5. Count and memory

- **Count:** default is 22 long-running (17 protocol, 4 application, 1 deployment-only) plus the one-shot. Demo is 24; Ollama adds one. I's 19 and N's 21 both change.
- **Memory (unmeasured estimate):** about 1.1 GiB resident, 1.2 in demo. Proposed limits sum to 3.7 GiB (4.0 in demo) of the 7.7 GiB VM: signers 96m, nodes and sequencer 256m, edge 64m, watchtower, verify2 and actor 128m, others 192m.
- **Parallel tests:** I's nine concurrent test containers will not fit beside a running stack; cap near four.

### OPEN QUESTIONS
1. Is a ceremony that sees every key once acceptable, or must holders generate in place (F.4, M.5, N.4 lean so), costing a networked genesis handshake?
2. One owner console and cold signer for all three owners, or a pair per owner?
3. May `make up` always carry the harness pair and demo hooks?
4. Keep G.1's `guest.localhost` and `host.localhost` origins or rename to app names? G notes Safari on macOS 15 resolves neither.
5. Does `10.213.77.0/24` clash with the user's other Docker projects or VPN?
