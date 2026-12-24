# Protocol / application boundaries

The [WWAA v5.6.2 draft](docs/design/MIGRATION-5.6.md) separates model-facing code,
brokers and keys and requires checks on proposals before signing (CLI-001 and
CLI-003, p.381). The PoC keeps application terms opaque to the protocol. An
application still needs to understand their critical semantics before acceptance
(CLI-013 through CLI-016, p.384).
The plane map, rule IDs, lints and canaries are design-brief mechanisms, not specification
requirements or a conformance claim. Static lints are conservative tripwires. Runtime rules
7-11, 14 and 15 are `make boundaries-stack` against a stack that is already running. Built-image
locks are `make images-check`. A check that is not on this branch stays marked `(planned; milestone)`.

Run all checks owned by this milestone:

```sh
make boundaries-static
```

This executes `python3 tools/boundary_static.py`. It checks the current tree and runs the
import-linter clean fixture and every planted import violation offline in
`wwaa-poc/protocol-test:local`. The unit and non-Docker canary suite is `make wp WP=0C`.
Any finding prints `file:line: RULE-ID explanation` and makes the command fail.

`make test-stack` exercises the live Act 1 flow, audit and runtime probes in isolated Compose
projects. It runs the clock and approval probes after the audit because they change demo state.
It checks disabled hooks with a separate genesis. Check the individual
`hooks.enabled-network` result for harness reachability to the running services.

## Receiving signed peer messages

The mesh listener applies its own policy even when the sender uses no SDK.
The protocol service checks the signed payload type against the selected
channel, fetches the sender's current ledger view and verifies the envelope
against that view. The receiver supplies its execution domain and audience.
When an active writer fence exists, the signed fence must match. An unavailable
or stale view stops admission. A scope refusal leaves the replay nonce unused.

| Receiver channel | Permitted signed payloads |
| --- | --- |
| Route interest | Discovery interest or advert |
| Reply to a route interest | Advert only |
| Quotes | Quote or acceptance |
| Consultations | Observation, dispute disposition or completion attestation |
| SPINE episodes | Access release or reseal request |

Unsupported combinations are refused. The authenticated type selects the
handler. Admission can record an unpromoted Episode. A nonce, accepted Episode
or notification cannot settle a hold. The ledger enforces its own domain,
writer, terms, counterparty and accounting rules at application. A lost reply
requires a lookup of the original operation. Treat missing evidence as
unresolved. Peer admission relies on the configured ledger status service and
checkpoint freshness. This PoC has no independent per-account inclusion proof.

Run the direct receiver tests with
`K=test_peer_admission_requires_current_scope make wp WP=NODE`.
These fixtures use disposable delegate keys and simulated ledger state.

## Opt-in checkout boundary

OpenStay Host uses `sdk/wwaa_app_sdk/closure.py` for the separate
`/agent/v1/commerce-close/1.0` listener. The SDK sends the local bearer grant
and the selected operation to `protocol/wwaa_services/agent_node/close_service.py`.
Only the owner service manages the signing key, reservations and journal.
The UI can ask that service to prepare, execute, close or reverse a booking.
Access to the UI therefore conveys real control over this disposable fixture.

This hand-written adapter is outside the generated Local Agent API v1 contract.
The existing Compose network and signer probes do not exercise the standalone
listener. See the [checkout tests](docs/design/DELIVERY.md) for that path.
The [T17 harness](docs/design/T17.md) uses the external public SDK only in a
disposable adapter process. Its controller accepts a fixed action set on
loopback and returns redacted events. It cannot access existing Compose
accounts or the single-authority checkout through the scenario API.
Run only a trusted SDK checkout. This is process separation on one local
machine, without a separate OS identity or remote authority.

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
| `.env.example` | deployment | present |
| `.github/` | tooling | reserved for CI activation |
| `.gitignore` | tooling | present |
| `.import_linter_cache/` | tooling | optional cache (not in repository) |
| `.importlinter` | tooling | present generated snapshot |
| `.pytest_cache/` | tooling | optional cache (not in repository) |
| `.ruff_cache/` | tooling | optional cache (not in repository) |
| `.venv/` | tooling | optional local environment (not in repository) |
| `.worktrees/` | tooling | optional local worktrees (not in repository) |
| `ARCHITECTURE.md` | docs | present |
| `BOUNDARIES.md` | docs | this file |
| `CONTRIBUTING.md` | docs | present |
| `LICENSE` | docs | present |
| `NOTICE` | docs | present |
| `LIMITATIONS_AND_RECONCILIATION.md` | docs | present |
| `Makefile` | tooling | present |
| `OWNERS.json` | tooling | present |
| `mk/` | tooling | work-package make targets |
| `README.md` | docs | present |
| `SECURITY.md` | docs | present |
| `TRADEMARKS.md` | docs | present |
| `apps/` | application | four application roots present |
| `build/` | tooling | optional build output (not in repository) |
| `deploy/` | deployment | present |
| `dist/` | tooling | optional build output (not in repository) |
| `docker-compose.override.yml` | deployment | prohibited by rule 3 (not in repository) |
| `docker-compose.yml` | deployment | present; include-only stack file |
| `docs/` | docs | present |
| `protocol/` | protocol | present |
| `pyproject.toml` | tooling | root tool configuration |
| `run/` | deployment | local run metadata and reports (not in repository) |
| `scenarios/` | harness | control and fixture code present |
| `scripts/` | tooling | demo command entry point |
| `sdk/` | bridge | present |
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
| `wwaa_app_sdk` | `sdk/wwaa_app_sdk` | bridge | itself only |
| `openstay_host` | `apps/openstay_host/openstay_host` | application | itself and `wwaa_app_sdk` |
| `wwaaa_client` | `apps/wwaaa_client/wwaaa_client` | application | itself and `wwaa_app_sdk` |
| `nomad_client` | `apps/nomad_client/nomad_client` | application | itself and `wwaa_app_sdk` |
| `turnover_oracle` | `apps/turnover_oracle/turnover_oracle` | application | itself and `wwaa_app_sdk` |
| `scenarios` | `scenarios` | harness | narrative/control: no protocol; redteam rules are separate |

Applications may use their approved web libraries; “only itself and the SDK” constrains project
imports, not FastAPI/Jinja/HTTP dependencies. Protocol never imports applications, the SDK,
scenarios or tests. No deployed image should contain the co-installed test graph.

## The 15 rules and their checks

“Current” means the command and check exist on this branch. Future work carries an explicit
`(planned; milestone)` marker. The 0C static target currently covers the plane map, distribution
manifests, 12 import contracts and their 12 canaries, AST/template checks, vocabulary,
htmx and guest application independence.

| # | Rule and exact check command | Enforcement |
|---|---|---|
| 1 | Separate distributions with locked dependencies. Current static check: `python3 tools/boundary_static.py --only dependencies`. Per-image lock comparison: `make images-check`. | Current: the four existing application manifests are allowlisted. Built-image `pip freeze` and importable-name locks: `make images-check`. |
| 2 | Import contracts, application independence, `oqs` confinement, secret-operation isolation, core web-library ban and harness isolation: `python3 tools/boundary_static.py --only imports`. | Current: 12 contracts pass and 12 planted violations fail. Configuration regenerates for existing roots, including the narrative and control harness contracts. |
| 3 | No image contains both planes; forbidden modules and `liboqs*` are absent; no bind mounts or override. Current base-image probe: `make smoke`. Built-image check: `make images-check`. Running bind mounts: `make boundaries-stack RULE=7`. | Current: `make smoke` checks protocol material in `app-base`. `make images-check` checks built-image packages and `liboqs*`. `make boundaries-stack RULE=7` checks mounts on the running project. The override file is prohibited and is not in the repository. |
| 4 | Applications delegate cryptography and money arithmetic to the node. Run `python3 tools/boundary_static.py --only ast` and `make wp WP=NODE K=unissued_terms_references`. | Current checks include AST and template lint over `apps/` and `sdk/`. Terms authoring checks local document IDs and roles. `tests/protocol/node/test_m2_promotion.py` covers the signed catalogue path. |
| 5 | No application-domain vocabulary in protocol source, strings, comments, schemas, registries, SQL or templates: `python3 tools/boundary_static.py --only vocab`. Second domain on unchanged images (planned; M1). | Current: token lint and frozen core action contracts. The unchanged-image second-domain demonstration (planned; M1). |
| 6 | Change opaque application terms while keeping protocol terms fixed. Run `make wp WP=GATE K=app_terms_mutation` and `make wp WP=NODE K=app_terms_mutation`. | Current checks require distinct term IDs and compare decisions, hold previews, exposure, selected signer context fields and hold postings in process. Signed bytes include the changed ID. |
| 7 | Declared closed topology, signer networking, volume holders and loopback publication: `make boundaries-stack RULE=7`. | Current: compose declaration and running-container inspection. |
| 8 | Compare runtime TCP and DNS reachability with the allow-matrix using `make boundaries-stack RULE=8`. | Current probes check address pairs and default routes. The external connection attempt is opt-in. |
| 9 | Local Agent API and WWAP border are separate authenticated listeners with scoped capabilities: `make boundaries-stack RULE=9`. | Current: cross-network and token probes. |
| 10 | Signer socket accepts only after ALLOW and audit entries join one-to-one: `make boundaries-stack RULE=10`. | Current: runtime counters and the audit join. |
| 11 | Trusted pages render validated bytes; untrusted text stays data; writes require Origin/CSRF/code: `make boundaries-stack RULE=11`. | Current: hostile-text, same-origin sha384 script, header and write-guard probes against trusted pages. |
| 12 | Check schema, service OpenAPI and SDK generation with `make contracts-check`. Compare route tables and committed snapshots in `make test-all`. | Current checks cover registered exports and routes, including `tests/protocol/api_contract/test_openapi_contract.py`. Historical compatibility across changed snapshots requires separate review. |
| 13 | Compare the guest applications with `python3 tools/boundary_static.py --only guests`. Exercise Nomad's transfer and resolution with `make story RUN_ID=story`. | Current checks compare files and Python function bodies across the guest apps. Act 3 uses Nomad after the original services stop. Act 1 parity on identical protocol image digests remains open. |
| 14 | Demo controls are governed, authenticated, forward-only, journaled and absent when disabled. Current unit suite: `make ctrl-test`. Runtime check: `make boundaries-stack RULE=14`. | Current: control implementation unit tests, and the hooks listener, journal and disabled-state probes. |
| 15 | Every amount shown by an app equals its node's API value: `make boundaries-stack RULE=15`. | Current: stack comparison of marked amounts with the node display string. |

The integrator-owned aggregate `make boundaries` runs `boundaries-static`, `manifest-check`,
`render-compose` and `images-check`. Folding `boundaries-stack` into that aggregate remains
(planned; M1). Run the runtime rules directly with `make boundaries-stack`.
Rules 6 and 12 have current checks owned by other packages; those checks are not part of 0C's
`boundaries-static` target.

## Rule 1 manifest scope

The four existing `apps/<app>/pyproject.toml` manifests are checked, and so is the present
`sdk/pyproject.toml`. `protocol/pyproject.toml` (planned; M0) joins the same
check when it appears. The check parses `[project] dependencies` and
`[project.optional-dependencies]`. Protocol permits its pinned image libraries; SDK permits `httpx`
and `pydantic`; each app permits `wwaa-app-sdk` and the approved application web stack. Unknown
dependencies and malformed dependency arrays fail. The Python 3.9 host parser accepts the
string-array TOML subset used by these manifests. Built-image locks are `make images-check`
and require the built runtime images.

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

Python below `apps/` and the SDK source directory `sdk/` rejects imports of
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

## Rule 13 guest application independence

The checker compares file bytes across `apps/wwaaa_client/` and `apps/nomad_client/`
regardless of filename. It rejects duplicate files (`R13-FILE`), symbolic links, missing
guest Python sources and unparseable Python (`R13-SOURCE`). It ignores cache directories
named `__pycache__`, `.pytest_cache` and `.ruff_cache`, and Finder's `.DS_Store` files (not in repository).
Each package may ship its copy of `static/vendor/htmx.min.js` only if it matches
`third_party/htmx/htmx.min.js` byte for byte. Both apps use the common SDK outside these trees.

`R13-BODY` compares Python syntax trees for functions and methods, including nested and
async definitions. It treats a lambda as a single return. Function names, signatures,
decorators, leading docstrings, comments and layout do not affect the comparison.
Only a docstring alone, a lone `pass` or a lone `...` after removing the docstring counts
as a stub. The file comparison still applies. All returns count, even a one-line constant.
Changing identifiers inside the body or rewriting equivalent logic can evade this check.
`tests/boundary/static/test_guest_independence.py` plants a copied template, a renamed
method and a matching lambda and checks the CLI failure.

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
