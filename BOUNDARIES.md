# Protocol / application boundaries

This is an independent, unofficial PoC. The process and bridge separation follows the public
draft's CLI-001 and CLI-003 ideas (p.366); opaque application terms follow CLI-015 (p.369).
The plane map, rule IDs, lints and canaries are design-brief mechanisms, not specification
requirements or a conformance claim. Static lints are conservative tripwires: image, network and
runtime checks in later milestones are the backstops.

Run all checks owned by this milestone:

```sh
make boundaries-static
```

This executes `python3 tools/boundary_static.py`. It checks the current tree and runs the
import-linter clean fixture and every planted import violation offline in
`wwaa-poc/protocol-test:local`. The unit and non-Docker canary suite is `make wp WP=0C`.
Any finding prints `file:line: RULE-ID explanation` and makes the command fail.

## Plane map

`tools/plane_map.py` is authoritative. `protocol` is domain-agnostic; `sdk` is the only application
bridge; `apps` contains independent server-rendered applications; `scenarios` is the demo harness.
Absent declared roots are accepted during parallel development. An unknown top-level path, an
undeclared Python package/module on a source path, or a declared name at the wrong path fails.

| Top-level path | Plane | Status |
|---|---|---|
| `.claude/` | tooling | optional local configuration (not in repository) |
| `.dockerignore` | deployment | present |
| `.DS_Store` | tooling | ignored local metadata (not in repository) |
| `.env` | deployment | optional local secrets; never read by these checks (not in repository) |
| `.env.example` | deployment | deployment template (planned; M1) |
| `.gitignore` | tooling | present |
| `.import_linter_cache/` | tooling | optional cache (not in repository) |
| `.importlinter` | tooling | present generated snapshot |
| `.pytest_cache/` | tooling | optional cache (not in repository) |
| `.ruff_cache/` | tooling | optional cache (not in repository) |
| `.venv/` | tooling | optional local environment (not in repository) |
| `.worktrees/` | tooling | optional local worktrees (not in repository) |
| `ARCHITECTURE.md` | docs | present |
| `BOUNDARIES.md` | docs | this file |
| `LICENSE` | docs | present |
| `LIMITATIONS_AND_RECONCILIATION.md` | docs | present |
| `Makefile` | tooling | present |
| `OWNERS.json` | tooling | present |
| `mk/` | tooling | work-package make targets |
| `README.md` | docs | present |
| `SECURITY.md` | docs | present |
| `apps/` | application | three application roots present; guest app planned separately below |
| `build/` | tooling | optional build output (not in repository) |
| `deploy/` | deployment | present |
| `dist/` | tooling | optional build output (not in repository) |
| `docker-compose.override.yml` | deployment | prohibited by rule 3 (not in repository) |
| `docker-compose.yml` | deployment | include-only stack file (planned; M1) |
| `docs/` | docs | present |
| `protocol/` | protocol | present |
| `pyproject.toml` | tooling | root tool configuration |
| `run/` | deployment | optional local sockets (not in repository) |
| `scenarios/` | harness | control and fixture code present |
| `scripts/` | tooling | demo shim (planned; M1) |
| `sdk/` | bridge | Local Agent API SDK (planned; M1) |
| `tests/` | test | per-plane tests and fixtures |
| `third_party/` | tooling | vendored browser asset |
| `tools/` | tooling | Python 3.9 standard-library host checks |

Declared import roots:

| Import root | Source path | Plane | May import project code from |
|---|---|---|---|
| `wwaa_core` | `protocol/wwaa_core` | protocol | `wwaa_core` and lower layers only |
| `wwaa_ledger` | `protocol/wwaa_ledger` | protocol | itself and `wwaa_core` |
| `wwaa_services` | `protocol/wwaa_services` | protocol | itself, `wwaa_ledger`, `wwaa_core` |
| `wwaa_verify2` | `protocol/wwaa_verify2` | protocol | itself only; otherwise standard library only |
| `wwaa_app_sdk` | `sdk/wwaa_app_sdk` (planned; M1) | bridge | itself only |
| `openstay_host` | `apps/openstay_host/openstay_host` | application | itself and `wwaa_app_sdk` |
| `wwaaa_client` | `apps/wwaaa_client/wwaaa_client` (planned; M1) | application | itself and `wwaa_app_sdk` |
| `nomad_client` | `apps/nomad_client/nomad_client` | application | itself and `wwaa_app_sdk` |
| `turnover_oracle` | `apps/turnover_oracle/turnover_oracle` | application | itself and `wwaa_app_sdk` |
| `scenarios` | `scenarios` | harness | narrative/control: no protocol; redteam rules are separate |

Applications may use their approved web libraries; “only itself and the SDK” constrains project
imports, not FastAPI/Jinja/HTTP dependencies. Protocol never imports applications, the SDK,
scenarios or tests. No deployed image should contain the co-installed test graph.

## The 15 rules and their checks

“Current” means the command and check exist on this branch. Future work carries an explicit
`(planned; milestone)` marker. The 0C static target currently covers the plane map, distribution
manifests, 12 import contracts and their 12 canaries, AST/template checks, vocabulary, and htmx.

| # | Rule and exact check command | Enforcement |
|---|---|---|
| 1 | Separate distributions with locked dependencies. Current static check: `python3 tools/boundary_static.py --only dependencies`. Per-image lock comparison through `make smoke` (planned; M1). | Current: the three existing application manifests are allowlisted. Built-image `pip freeze` and importable-name locks (planned; M1). |
| 2 | Import contracts, application independence, `oqs` confinement, secret-operation isolation, core web-library ban and harness isolation: `python3 tools/boundary_static.py --only imports`. | Current: 12 contracts pass and 12 planted violations fail. Configuration regenerates for existing roots; the narrative contract (planned; M1) joins automatically. |
| 3 | No image contains both planes; forbidden modules and `liboqs*` are absent; no bind mounts or override. Current base-image probe: `make smoke`. Full check: `make boundaries-stack` (planned; M1). | Current: the base-image probe checks protocol material in `app-base`. Full runtime-image and compose inspection (planned; M1). |
| 4 | Applications do not hash, canonicalise, sign, seal or perform money arithmetic. Current AST/template check: `python3 tools/boundary_static.py --only ast`. Node content-ID check: `make test-protocol K=content_id` (planned; M1). | Current: AST and template lint. Node-issued content-ID rejection (planned; M1). |
| 5 | No application-domain vocabulary in protocol source, strings, comments, schemas, registries, SQL or templates: `python3 tools/boundary_static.py --only vocab`. Second domain on unchanged images: `make test-stack K=second_domain` (planned; M1). | Current: token lint and frozen core action contracts. The unchanged-image second-domain demonstration (planned; M1). |
| 6 | Decisions depend only on typed protocol terms; opaque application terms change only their digest. Current gate mutation test: `make wp WP=GATE K=app_terms_mutation`. | Current: gate decisions and signed contexts are mutation-tested. Full signer-request and ledger-posting non-interference (planned; M1). |
| 7 | Declared closed topology, signer networking, volume holders and loopback publication: `make boundaries-stack` (planned; M1). | Compose and container inspection (planned; M1). |
| 8 | Runtime TCP/DNS reachability equals the allow-matrix and workloads have no internet: `make boundaries-stack` (planned; M1). | Probes from every workload (planned; M1). |
| 9 | Local Agent API and WWAP border are separate authenticated listeners with scoped capabilities: `make boundaries-stack` (planned; M1). | Cross-network and token probes (planned; M1). |
| 10 | Signer socket accepts only after ALLOW and audit entries join one-to-one: `make test-stack K=signer` (planned; M1). | Runtime counters and the audit join (planned; M1). |
| 11 | Trusted pages render validated bytes; untrusted text stays data; writes require Origin/CSRF/code: `make test-stack K=trusted_pages` (planned; M1). | Hostile-text and request tests against trusted protocol pages (planned; M1). |
| 12 | Committed schemas are drift-checked with `make contracts-check`. Live OpenAPI route/SDK equality and additive-freeze checks (planned; M1). | Current: generated wire and registry schema bytes are checked. Live route and generated-SDK checks (planned; M1). |
| 13 | Application layer is replaceable; Nomad completes Act 3 and guest implementations share no code: `make test-stack K=client_parity` (planned; M3). | Nomad exists; the guest application and Act 3 parity check (planned; M3). |
| 14 | Demo controls are governed, authenticated, forward-only, journaled and absent when disabled. Current unit suite: `make ctrl-test`. Runtime check: `make test-stack K=demo_controls` (planned; M1). | Current: control implementation unit tests exist. Full listener, journal and disabled-state runtime governance (planned; M1). |
| 15 | Every amount shown by an app equals its node's API value: `make test-stack K=amounts` (planned; M1). | Stack comparison (planned; M1). |

The integrator-owned aggregate `make boundaries` (planned; M1) will combine static and stack tiers.
Rules 6 and 12 have current checks owned by other packages; those checks are not part of 0C's
`boundaries-static` target.

## Rule 1 manifest scope

The three existing `apps/<app>/pyproject.toml` manifests are checked. The distribution manifests
`protocol/pyproject.toml` (planned; M0) and `sdk/pyproject.toml` (planned; M0) will join the same
check when they appear. The check parses `[project] dependencies` and
`[project.optional-dependencies]`. Protocol permits its pinned image libraries; SDK permits `httpx`
and `pydantic`; each app permits `wwaa-app-sdk` and the approved application web stack. Unknown
dependencies and malformed dependency arrays fail. The Python 3.9 host parser accepts the
string-array TOML subset used by these manifests. Built-image locks and installed-distribution
comparison (planned; M1) require runtime images.

## Rule 2 generated contracts

`.importlinter` is a generated snapshot for direct inspection. Refresh it with
`python3 tools/boundary_static.py --write-importlinter`. The enforced command does not trust that
snapshot: it generates effective INI for roots currently on disk and feeds it to import-linter
2.18 through a temporary file in the offline container.

Contracts forbid all existing project roots except each module's declared neighbors. They also
cover indirect imports, `oqs` (with only `wwaa_core.crypto_pq` direct-import exemptions),
`wwaa_core.crypto_pq.secret` from agent node/inspector, and the five web libraries in core/ledger.
`wwaa_verify2` additionally gets an AST standard-library check so an arbitrary unknown third-party
root cannot evade a finite forbidden list. Relative verifier imports and `tomllib` are allowed.
On Python 3.9 hosts, standard-library discovery combines builtins, pure-Python modules,
`lib-dynload` extensions and a short explicit extension-module list, so modules such as
`unicodedata`, `math`, and `binascii` remain recognised.

## Rule 4 heuristic and limits

Python below `apps/` and the SDK source directory `sdk/` (planned; M1) rejects imports of
`hashlib`, `hmac`, `oqs`, `cryptography`, `nacl`, `rfc8785` and `importlib`; `zlib.crc32`; `uuid.uuid3/uuid5`; `AF_UNIX`; `__import__`,
`eval`, `exec`; direct common hash/sign/verify/key-generation calls; and sorted-key JSON
canonicalisation. Aliased imports are resolved for the named operations.

The standard-library `secrets` module is allowed only for `token_urlsafe`, `token_hex`,
`token_bytes`, and `compare_digest`. Applications need unpredictable anti-forgery tokens and
idempotency keys, and constant-time comparison of those tokens; these operations do not hash,
sign, or compute protocol digests. Every other `secrets` name fails, including wildcard imports,
import aliases, and dynamic `getattr` access to a non-allowlisted name.

Amounts are opaque strings. The amount heuristic taints variables, parameters, attributes and
mapping keys whose snake/camel-split names contain: `amount`, `amounts`, `balance`, `balances`,
`bond`, `budget`, `cost`, `fee`, `fees`, `lien`, `micros`, `microunits`, `payment`, `payout`,
`price`, `quote`, `rebate`, `royalty`, `subtotal`, or `total`. Taint propagates through assignment,
iteration, tuples and call results. Arithmetic, unary signs, numeric conversion and numeric
aggregation of tainted values fail. Variable, argument and return annotations are not executable
expressions: union pipes in plain, quoted or nested annotations are skipped. Arithmetic and bitwise
operations on amount-like values in executable code still fail. This is intentionally name-based:
it does not infer API schemas, follow inter-function flows, or catch a generically named value.
Obfuscated Python can evade any lexical lint; image isolation and rule 15 provide the behavioral
backstop.

Every Jinja expression below `apps/` rejects `+`, `-`, `*`, `/`, `//`, `%` and `**`, irrespective
of names. Operators inside quoted template strings are display text. The numeric filters are
`abs`, `ceil`, `float`, `floor`, `int`, `max`, `min`, `round`, and `sum`. `length` and `count` are
allowed for collections because counting list items is not amount arithmetic; they still fail on
an amount-like input such as `amount` or `preview.total`. Terminal collection nouns `contributors`,
`entries`, `items`, `legs`, `records`, `results`, and `rows` identify lists even when another name
component is amount-like, as in `payout_legs`. Arithmetic and computing filters receive no such
exception.

## Rule 5 vocabulary and allowlist

The lint scans every UTF-8 file below `protocol/`, including Python strings/comments/identifiers,
JSON, SQL and templates. Python uses `tokenize`: each identifier, string literal and comment is a
separate unit, so `for check in self.checks` cannot join into a forbidden token. Identifiers split
on underscores and case changes. Other text files match whole words and the phrases `check in`,
`check-in`, `check out`, and `check-out`. The lint recognises common inflections and joined forms
such as `check_out`, and rejects the brief's application terms plus application and persona names.
Generic ledger terms such as `booked` remain valid. Non-UTF-8 input fails rather than silently
skipping possible protocol text.

The default allowlist is `tests/boundary/static/protocol_vocab_allowlist.txt`. Each active line is:

```text
path-glob<TAB>token<TAB>written justification of the non-domain sense
```

For example, a narrowly scoped `host` entry can justify a TCP endpoint hostname. An entry for an
unbanned token, a missing/short reason, or an exemption that matches nothing is an error. Keep
entries path-specific; a global exemption weakens the rule. Lexical matching cannot prove that a
generic schema is domain-agnostic, so schema review and the second-domain test remain necessary.

## Adding a package without weakening a rule

1. Assign its top-level path and import root to exactly one plane in `tools/plane_map.py`, with an
   owner in `OWNERS.json`. Use the declared source layout; never hide a new root below tests or
   fixtures to avoid discovery.
2. Keep application project imports limited to that application and `wwaa_app_sdk`. Do not add
   `allowed_imports` to bypass an architectural edge. `oqs` exemptions must stay inside
   `wwaa_core.crypto_pq`.
3. Update the rule 1 dependency allowlist only when the approved image locks gain the same
   dependency. A new third-party dependency requires the integrator change process.
4. Add a clean fixture and a planted violation for every new check. Run the clean tree and prove
   the canary fails for the expected rule ID; an import error alone is not a valid canary result.
5. Refresh `.importlinter`, run `make boundaries-static` and `make wp WP=0C`, then run the stack
   tier when the corresponding images and services exist.
6. If the package belongs to another work package, request the plane-map/allowlist change instead
   of editing outside ownership. The generated effective contracts tighten automatically once the
   declared root appears.

Only htmx 2.0.11 is vendored for browser behavior. Every file named `htmx.min.js` must be
byte-identical to `third_party/htmx/htmx.min.js`; drift fails `HTMX002`.
