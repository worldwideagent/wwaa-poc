## Review V2 - Feasibility on this Mac

| ID | Sev | Problem | Evidence | Exact edit |
|---|---|---|---|---|
| V2-01 | blocker | The 60 s demo is undercounted. I count about 10 cold-root signs and 11 blocks (43 128s signatures): 36-62 s at Appendix N's own unit costs, before unbudgeted polling. | N.2 "Total 5 / 10 (30 signatures)"; J Act 3 has three owner signatures; R5 adds Act 4 mandates; R3 forces a third Act 4 block; A's `GET /events?cursor=` has no wait. | M0: "measures 128s signing in the image with 3 concurrent signers and sets the block and cold-root budget from it." Decisions: "The event feed long-polls." What you get: "`make demo` = untimed reset + timed narrative; only the narrative carries the 60 s target." |
| V2-02 | blocker | Fresh named volumes are root-owned, yet services run non-root with `cap_drop: ALL` and per-service UIDs: SQLite files, signer sockets and key files fail on permissions. Start-up has three stories. | Plan "generates demo keys into named volumes"; F.4 "key generated in place"; N.4 "seed" one-shot. | "`make setup` runs two root one-shots outside the `up` graph (no network, caps CHOWN and DAC_OVERRIDE only): `key-ceremony` alone writes keys and `trust/genesis.json`, a no-op if present; `volume-init` then chowns every volume to its manifest uid. Socket volumes are tmpfs with uid/gid/mode options. Rule 7 names both as its only exceptions." |
| V2-03 | major | A port clash aborts `up`. | "inspector 8080, guest app 8081..."; other Docker projects present. | "Ports and public origins come from `.env` (`WWAA_PORT_*`); Host and Origin allow-lists derive from them. `make doctor` runs first: port owners, network count, VM memory." |
| V2-04 | major | `*.localhost` fails in Safari on macOS 15, in host Python, and for scripted users in containers (the Host allow-list rejects service names). | G.1 "`guest.localhost:8081`"; WebKit bug 160504, comment 19: failing on macOS 15.7. | "Chrome or Firefox at `http://<ui>.localhost:<port>`. Safari fallback: `http://localhost:<port>`, owner console `http://127.0.0.1:8090` (separate cookie jar); both allow-listed. Each UI container has its public hostname as a network alias and listens on its published port, so scripted users use the same URLs." |
| V2-05 | major | 12 bridge networks (mesh, 4 app-node, 6 per-UI, plus an unstated publishing bridge for `edge-proxy`) draw on 31 default subnets shared with other projects. | moby `ipamutils` defaults: 15 /16 plus 16 /20. | "Every network declares `ipam`: a /28 (mesh /27) from `${WWAA_SUBNET_BASE}.0/24`. `edge-proxy` also joins `edge-out`, the only non-internal bridge, masquerade off; it is a stdlib asyncio forwarder on the app base image." |
| V2-06 | major | Host tooling exceeds the host (Python 3.9; no pytest, PyYAML, `timeout`) and rule 7 bans `docker.sock`, so runtime checks and the exit drill have no runner. | Rules 3, 7, 8 need the docker CLI; N.5 "wraps the run in `timeout 60`"; J Act 3 step 5 "`docker compose stop`". | "Host-side tools (runtime boundary checks, ownership, doctor) are Python 3.9 stdlib only, read `docker compose config --format json` and `docker inspect`, and use JSON manifests. Timeouts run inside containers. In the exit drill a node that sees its own writer fence exits; `make demo` on the host stops the guest signer and app." |
| V2-07 | major | Nine worktrees on one daemon collide on project name, image tags and ports; wall-clock assertions flake. | I "peak 9 concurrent"; H.1 "session fails at 60" (caps: H.1 14, N.5 23). | "Work-package runs set `COMPOSE_PROJECT_NAME=wwaa-<WP>`, publish no ports, and use base images tagged by lock-file hash built only by the integrator. Wall-clock checks live only in serial `make timing`; tests assert one signature-count table." |
| V2-08 | minor | "Offline" holds only after setup, with two leaks. | liboqs-python git-clones a missing liboqs; FastAPI's default `/docs` loads CDN scripts. | "`make setup` is the only networked target; the rest use `--no-build`, `pull_policy: never` and digest-pinned `FROM`. A Dockerfile `RUN` asserts liboqs version and mechanisms; runtime images hold no git or cmake. FastAPI apps set `docs_url=None, redoc_url=None`." |

**Five likeliest first-run failures, in order (cheapest change is the edit in each row):** V2-02, V2-03, V2-04, V2-01, V2-05.

**Untested; M0 must measure:**
- 128s and 128f signing in the image, alone and 3-way.
- Cold start of 23 containers.
- Idle memory (I estimate 1.0-1.6 GiB of the shared 7.7 GiB VM).
- Publishing through `edge-proxy` with masquerade off.
- `*.localhost` aliases resolving inside containers.
- tmpfs volume ownership and `SO_PEERCRED` across containers.
- The minimal liboqs build importing and signing in threads.
- `include` with cross-file networks on Compose 5.0.2.

STILL UNVERIFIED
- Absent from the journals: Review T, Appendix P, Appendix X, Review U, Audits K1-K5.
- I ran no Docker or host probes (outside my allowed commands), so existing networks, listeners on 8080-8090, installed browsers and free VM memory are unknown.
- The 43-signature recount is my reading of J and K under R3 and R5; all timings derive from Appendix N's estimates.
- liboqs: I read `filter_algs` in 0.17.0 (the family switch stays on for the listed tokens); nothing was built.
