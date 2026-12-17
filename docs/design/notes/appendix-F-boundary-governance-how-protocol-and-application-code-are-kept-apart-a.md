## Appendix F - Boundary governance: how protocol and application code are kept apart, and how that is enforced

Rule [user]: the planes share no distribution, image, network, volume, UID or vocabulary; the only bridge is `wwaa_app_sdk` over the Local Agent API. CLI-001 demands "actual process/credential/IPC controls" [spec p.366]. Every check exits non-zero. Items are [poc] unless tagged. `wwaa_services` is the import name of `protocol/services`; checks live in `tests/boundary/`.

### F.1 Layers (B2, B5-B8 are F.2-F.6)

| # | Layer | Exact check | Tier |
|---|---|---|---|
| B1 | Packaging | `test_packaging.py` allow-lists each `pyproject.toml`: `wwaa-protocol` no SDK or apps; `wwaa-app-sdk` only `httpx`, `pydantic`; each app only SDK, `fastapi`, `uvicorn`, `jinja2`, `python-multipart` | static |
| B3 | Build context | compose YAML asserted: app `context: apps/<self>` plus `additional_contexts: sdk`; protocol `context: protocol` | static |
| B4 | Image contents | Each app image: `docker run --rm --network none --entrypoint python IMG -c "import importlib.util as u,sys; sys.exit(any(u.find_spec(m) for m in MODS))"`, MODS = `oqs`, `cryptography`, protocol roots, other apps; `find / -xdev -name "liboqs*"` empty. Protocol images: MODS = SDK, apps | stack |
| B9 | Negative controls | planted violations in `tests/boundary/canaries/` must fail B2 and B8 | static |

SDK holds typed models, HTTP client, problem+json errors [spec p.470], app bearer token; never keys, hashing, canonicalisation, signature checks or domain words (digests are opaque strings).

### F.2 Import contracts (B2, static: `lint-imports .importlinter`)
Verified: import-linter 2.18 is BSD-2-Clause, dev-only, Python >= 3.11; `root_packages` takes a list; `include_external_packages = true` exposes root-level externals, stdlib included.

| Id | Type | Contract |
|---|---|---|
| C1 | layers | `wwaa_services` > `wwaa_ledger` > `wwaa_core` |
| C2 | forbidden | protocol roots -> SDK, apps, `scenarios`; SDK -> apps, `scenarios` |
| C3 | forbidden | apps, SDK -> protocol roots, `oqs`, `cryptography`, `nacl`, `rfc8785` |
| C4 | independence | the four apps |
| C5 | independence | the five `wwaa_services.*` services |
| C6 | forbidden | `wwaa_core` -> `fastapi`, `uvicorn`, `httpx`, `sqlite3`, `jinja2` |
| C7 | protected | `oqs` imported only by `wwaa_core.crypto_pq` |
| C8 | forbidden, indirect included | `agent_node`, `inspector` -> `wwaa_core.crypto_pq.secret` (keygen, sign, decapsulate): the broker process cannot sign [brief] |

### F.3 Network (B5, stack: `docker compose exec -T <svc> python -c`, `socket` only)

| From | Must fail | Must succeed |
|---|---|---|
| each app | resolving `ledger-sequencer`, `validator-*`, `watchtower`, other principals' nodes; TCP to their inspected IPs; TCP to `owner-console`, `inspector`, other apps; TCP to `1.1.1.1:443` | own node `/healthz` |
| each signer | `/sys/class/net` lists anything but `lo` | socket present |

`edge` hardening: `enable_icc=false`, `enable_ip_masquerade=false`.

### F.4 Mounts and identity (B6: compose YAML test, then `docker inspect`)

| Volume | Mounted only into |
|---|---|
| `<p>-sock` | `<p>-signer`, `<p>-node` [brief] |
| `<p>-hotkey` | `<p>-signer` (key generated in place) |
| `cold-roots`; `validator-<n>-key` | `owner-console`; `validator-<n>` |
| `<p>-spine`; `ledger-db`; `<app>-data` | `<p>-node`; sequencer; that app |

UIDs: protocol 10001-10005 by service type, apps 20001-20004. Signer checks `SO_PEERCRED` uid is its node. Every service: `read_only`, `cap_drop: [ALL]`, `no-new-privileges`; `docker.sock` mounted nowhere.

### F.5 Contract governance (B7, static)
- Committed `protocol/schemas/local-agent-api.v1.openapi.json` and `wire/*.schema.json`; drift test regenerates and compares bytes; `make schemas-update` is the only writer.
- SDK vendors a byte-identical copy; its methods map one-to-one to `operationId`s.
- Versioning: additive = minor; removal, rename, new required field or changed meaning = `/agent/v2`. `VERSIONS.lock` pins sha256 per version.
- `app_terms = {app_schema_cid, body}`: `body` is the only schema node lacking `additionalProperties: false` (schema-walk test). The node issues the cid; apps never hash. Protocol validates, bounds, digests into `term_cid` and stores `body`, never reads its keys. Price, holds, fees, splits, predicates and rights stay typed protocol fields [spec p.369, CLI-015]. Non-interference test: mutating `body` changes digests, never a broker decision.
- Protocol UIs autoescape `body` and label it unverified; `|safe` banned [spec p.368].

### F.6 Vocabulary lint (B8, static: `vocab_lint.py`, stdlib `ast` and `tokenize`)

| Scope | Banned | False-positive care |
|---|---|---|
| `protocol/**`, `tests/protocol/**` | whole tokens after snake/camel split: `openstay`, `listing`, `booking`, `rental`, `nightly`, `checkin`, `checkout`, `door`, `cleaning`, `turnover`, `guest`, `nomad`, persona names | bare `host`, `stay`, `property` excluded; `WWAAA-CLIENT/1.0` allowed [spec p.555]; at most 5 `# boundary: allow(word)` pragmas |
| `apps/**`, `sdk/**` (AST only) | C3 imports; `hashlib.shake_*`; calls `sign`, `verify`, `encap_secret`, `decap_secret`, `generate_keypair`; identifiers containing `private_key`, `secret_key`; `AF_UNIX`; `__import__`, `importlib.import_module`, `exec`, `eval` | UI copy not scanned |

Protocol names stay generic (offer, contract, conditional hold, sealed delivery); spec lodging rules [spec pp.279, 499] become app-plane profile data pinned by `term_cid`.

### F.7 Review and wiring
- `BOUNDARIES.md` columns: path, plane, may import, image, networks, owner, check ids. Test: one row per top-level path; rows equal `.importlinter` roots.
- `CODEOWNERS` rows: `/protocol/`; `/protocol/schemas/` and `/sdk/` (joint owners); each `/apps/<x>/`; boundary files. One row is one build agent's write scope [user].
- `make boundaries` = `boundaries-static` (test container: `lint-imports`, `pytest tests/boundary -m static`) + `boundaries-stack` (host `docker` CLI: B4-B6). `make test` runs `boundaries-static` first; `make test-stack` runs `boundaries-stack` before e2e.

### F.8 Replaceability
C4; no file hash shared between the two guest apps except vendored htmx; `test_client_parity.py` runs Act 1 through each against identical protocol image digests; the Act 3 bundle schema has no app-private fields [spec p.370].

### Honest limits
- One kernel, one Docker daemon: host compromise defeats every layer; no HSM [spec p.366].
- Both guest apps ride one node implementation: app-layer replaceability, not the two independent clients of CLI-024 [spec p.371].
- Lints are static, lexical tripwires (B4 is the backstop); the test image co-installs both planes and is never deployed.

### OPEN RISKS
- Shared `edge` joins apps, inspector and owner console and allows egress; the ICC and masquerade options are unproven on Docker Desktop (fallback: one edge network per UI).
- Red-team actors must sign: `scenarios.redteam` needs a `wwaa_core`-only exemption and its own mesh container.
- C8 requires a `crypto_pq.secret` split and puts FrodoKEM decapsulation in the signer.
- CODEOWNERS is advisory: no git repository yet.
- Stack checks (about 10 s) sit outside the 60-second budgets.
