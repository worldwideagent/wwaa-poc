# Topology findings (package 0D)

Measured on Docker Desktop for macOS with the stub images `wwaa-poc/stub:local`,
`wwaa-poc/edge:local` and `wwaa-poc/vol-init:local`. Those images were built with the
legacy builder (`DOCKER_BUILDKIT=0`, `docker build --pull=false`) from the `PY_IMAGE`
pin in `deploy/versions.env`. BuildKit could not open its activity log in this
environment, so the legacy builder is what this package uses.

The smoke is `make topo-smoke` (`deploy/smoke/topo_smoke.py`). It checks the manifest
against `docker compose config`, builds the three images, runs
`docker compose -p wwaa-poc -f docker-compose.yml up -d --wait`, probes the running
stack, then removes that project with `down -v`. The numbers below are from the run
that exited 0 after the health timeout was raised to 10s. Profiles `lan` and `ollama`
were off. The 24 running services were the unprofiled set; `vol-init` and `bootstrap`
had already exited 0.

The public draft separates the signing process from the networked process (pp. 330
and 366). This file does not copy that text. Socket paths, ports, the subnet and the
compose split come from the PoC brief (`PLAN.md` Architecture, `RULINGS.md`).

## Questions from "Settled at the first gate (M0)"

### Unix socket, peer uid, read-only mount

A tmpfs-backed named volume is shared by `sam-signer` (uid 10001) and `sam-node`
(uid 10002). The node connected to `/run/wwaa/delegate.sock` and the peer check
returned `allow 10002`. The signer connecting to its own socket returned `deny 10001`.
The cold socket returned `allow 10004` from `owner-console` and `deny 10006` from
`cold-device`. The verify2 socket returned `allow 10002` from `nomad-node` and
`deny 10007` from `nomad-verify2`. A write on the node's read-only socket mount
returned `write-fail 30` (EROFS).

The planned tmpfs volume and the read-only reader mount both worked. The table's
fallback, a read-write socket mount, was not applied. The checker compares uids.
An earlier probe on this Docker Desktop reported peer pid 0 across containers, so
the stub does not use the pid field.

### Volume ownership for non-root services

After `vol-init`, `sam-signer`'s key directory was `10001 10001 0o700` and
`stand-in-secret.txt` was `10001 10020 0o600`. A forced second `vol-init` exited 0
and the directory stayed `10001 10001 0o700`.

`vol-init` runs as uid 0 with capabilities `CHOWN` and `FOWNER` only. A fresh named
volume is not writable by the service uid (measured while bringing the one-shot up:
the signer got `EACCES` creating its key file). `vol-init` therefore chowns key
volumes as well as data volumes. That is the measured extension of ruling 5. A second
run on directories that were already mode 0700 succeeded, so `DAC_OVERRIDE` was not
added. Socket volumes are tmpfs with uid, gid and mode options and are not mounted
by `vol-init`.

### Per-holder keys and the genesis handshake

Each key holder wrote its own stand-in files. `bootstrap` has no network. It wrote
`/etc/wwaa/genesis/genesis.json` (827 bytes) naming `sam-signer`, `nomad-signer`,
`alex-signer`, `maya-signer`, `validator-1`, `validator-2`, `validator-3`,
`cold-device` and `redteam-actor`. The file does not contain the secret marker. A
forced second `bootstrap` exited 0 and the file stayed 827 bytes.

These files are markers (`stand-in-public` / `stand-in-secret`), not SLH-DSA or
FrodoKEM keys. `bootstrap` is already the network-less one-shot named in the M0
table, so that row's fallback shape is the design. Real key generation waits for
the signer image.

### Edge proxy, no route out, per-interface listeners

From the host, `127.0.0.1` ports 8080, 8081, 8082, 8083, 8084, 8085 and 8088 each
returned the matching backend: inspector, wwaaa-client-app, openstay-host-app,
nomad-client-app, scenario-runner, turnover-oracle-app, owner-console. Nothing is
published on `0.0.0.0`.

Every workload other than `edge-proxy` failed an outbound connect with errno 101
(`ENETUNREACH`). `edge-proxy` itself returned `connect-ok`. The `edge` network is
not internal, so that route is the design and is recorded rather than treated as a
failure. From `sam-node` and `sam-signer`, `example.com` and `host.docker.internal`
were `dns-fail -3`. A TCP attempt from `sam-node` to the mesh gateway
`10.213.77.1:53` returned `tcp-fail TimeoutError` (the gateway blackholes). That
attempt is recorded and is not an assertion.

Per-address binds, same run:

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

Errno 111 is `ECONNREFUSED` (the process is bound to another address). Errno 101
from the node to the validator is `ENETUNREACH`: `sam-node` is not on `ledger`, so
there is no route. That is the closed-network result ruling 4 asks for. The proxy
does not listen on its ui-network addresses.

The `lan` profile listens on 9081–9083 inside `edge` and does not publish those
ports. It was off during this run. Publishing it on `0.0.0.0` would break the
closed-port check, so that publish is omitted.

### `*.localhost`

Inside `scenario-runner`, `guest.localhost` resolved to `10.213.77.122`, and
`http://guest.localhost:8081/healthz` returned `wwaaa-client-app`.

The host resolver in the same run:

| Name | Result |
|---|---|
| inspector.localhost | `dns-ok 127.0.0.1` |
| guest.localhost | `dns-ok 127.0.0.1` |
| nomad.localhost | `dns-ok 127.0.0.1` |
| publisher.localhost | `dns-ok 127.0.0.1` |
| owner.localhost | `dns-ok 127.0.0.1` |
| host.localhost | `dns-fail` Errno 8 (name not known) |
| control.localhost | `dns-fail` Errno 8 (name not known) |

Fallback applied: open pages as `http://127.0.0.1:<port>`. Host `*.localhost` is
not a supported name on this Mac. `control.localhost` is an alias of the proxy
only, so a container that sits on both `harness` and `ui-control` has one address
for that name.

### Compose `include` and `up --wait`

`up -d --wait` on the root include file exited 0. `vol-init` and `bootstrap` exited
0, and each has a dependent, which is what makes `--wait` wait for a one-shot.
`edge-lan` and `ollama-gateway` were absent. The fallback of running one-shots from
`make setup` was not needed.

### Cold start and idle memory

Cold start is the `up --wait` that follows `down -v`, with the three images already
built. It took 60.541 s. A second `up --wait` while the stack was already running
took 6.955 s. That second figure is a re-wait, not a stop and start.

Idle RSS of the 24 running containers, summed from `docker stats`, was 249333537
bytes (237.8 MiB). The two one-shots had exited and are not in that sum. The
fallback "fewer always-on containers" was not taken. Milestone is a label, not a
compose profile: all 24 unprofiled services start together so `bootstrap` can read
every public file. `lan` and `ollama` stay off.

## Health timeout

The notes used a 3s health timeout. The first full `up --wait` marked
`nomad-verify2` unhealthy while its process log only said it was ready. An idle
probe of a healthy container on this VM took about 1.9–2.8 s, so 3 s sits inside
the noise once 24 containers start together. The manifest default is 10 s. The run
quoted above used 10 s and passed.

## Fallbacks taken

- Health timeout is 10 s. The notes said 3 s.
- Host pages are `http://127.0.0.1:<port>`. `*.localhost` is unreliable from this Mac.
- `vol-init` chowns key volumes as well as data volumes. The second run did not need `DAC_OVERRIDE`.
- `edge-proxy` keeps a default route because `edge` is not internal. Workloads on internal networks have none.

## Fallbacks not taken

- A read-write socket mount. The read-only mount returned EROFS.
- A ceremony one-shot beyond the designed network-less `bootstrap`. Keys stay stand-ins until the signer image exists.
- Publishing any port on `0.0.0.0`.
- Running one-shots outside Compose.
- Dropping always-on containers to save memory. Idle RSS was 237.8 MiB.

## Simplifications

These are also listed on the manifest. They are PoC choices, not measurements of the public draft.

- Services whose images are not built yet run `wwaa-poc/stub:local`. The label `wwaa.intended-image` names the later image.
- `ui-publisher` was added so the publisher page has the same shape as the other pages.
- Watchtower listens on 7310. `bootstrap` is uid 10009 and its intended image is the signer image. `edge-lan` is uid 30005.
- App-token volumes are omitted and `WWAA_APP_TOKEN` is unset. `OLLAMA_BASE_URL` is unset. The inspector has no data volume.
- The three local images were built by copying files onto the cached base image. No package was installed at build time.

## Left on the machine

The smoke removes project `wwaa-poc` with `down -v`. The three images above stay
cached. No other project's containers, images, networks or volumes are stopped or
removed.
