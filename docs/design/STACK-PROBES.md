# Runtime boundary probes

`make boundaries-stack` reads `deploy/services.manifest.json` and checks the already-running
Compose project. It never starts, stops, restarts, builds, or pulls anything. Every Docker
resource access is gated by `com.docker.compose.project=<manifest project>`. Host code uses the
Python 3.9 standard library and Docker CLI only. `make boundaries-stack-list` prints the public
probe names without contacting Docker. Select with `RULE=7` (repeat the variable as a space-separated
list for several rules) or `K=substring`; the CLI also supports repeatable `--rule`, `-k`, `--json`,
`--allow-not-run NAME`, and the opt-in flags `--egress-connect` and `--seed-approval`.
`make boundaries-stack` passes `--seed-approval`.

A missing service, page, token, audit field, approval card, or amount marker produces `NOT_RUN`.
A running service with manifest `stub_reason` produces `NOT_RUN` for behavioural probes.
Network-reachability probes use stub containers as sources, because their attachments are the
declared final ones: rule 9 `listeners.separation` and the rule 8 probes
`reachability.matrix`, `reachability.no-default-routes` and `reachability.egress-connect`. A stub whose exec fails is still `NOT_RUN`. Topology
checks (rule 7) still apply to stub containers. The command exits zero only
when every selected result is `PASS`, except for explicitly allowed `NOT_RUN` probe names. Details
and exceptions pass through one redactor; cross-container bearer values travel only in process
memory and exec stdin.

| Rule | Probe names | What is observed and from where | What it cannot show |
|---|---|---|---|
| 7 | `topology.running-set`, `topology.memberships`, `topology.networks`, `topology.volumes`, `topology.publication`, `topology.hardening` | Project-labelled container, network and volume inspections: running service set, attachments, internal flags, mount types/holders/access, port bindings, uid/gid, read-only rootfs, capabilities, no-new-privileges, memory and pids. | Inspection proves the current Docker configuration. It does not prove image contents, kernel enforcement beyond the requested settings, or that an unused declared network/volume is safe. |
| 8 | `reachability.matrix`, `reachability.no-default-routes`, `reachability.egress-connect` | From every networked container, including stubs, short DNS/TCP attempts to every endpoint address and name of a target, on every listener port of that target. That includes listener-less edge-proxy addresses and a node's mesh address on its API port. A name resolves on any shared network; TCP is expected only when the reached address is a declared listener on a shared network. `/proc/net/route` is read in each non-edge workload, including stubs. The optional probe connects once to `192.0.2.1:80`; it sends no Internet traffic by default. A running `ollama-gateway` is the named egress exception; `llm-out` without that profile is a violation. | A refused connect or failed lookup means that path failed at that moment, not that no alternate path, protocol, transient route, or future listener can exist. Route inspection does not exercise every egress mechanism. The optional address is documentation space, so its result is not a general Internet test. |
| 9 | `listeners.separation`, `listeners.tokens`, `listeners.runner-isolation`, `listeners.capabilities` | Mesh-to-API and app-to-border connects; `/agent/v1/health` with own, missing, wrong and another app's bearer; token-file names in `scenario-runner`; TCP connects from it to every node API and border by declared address, shared-network address and node name. Node names resolving to their hooks address is expected Docker behaviour for the rule 14 network; `x-wwaa-capability` on every committed API operation. | HTTP 401 demonstrates rejection by the current authentication path, not every capability check on every route. A filename scan cannot prove that a secret is absent under an unrelated name. Snapshot classification constrains declared capabilities, not implementation correctness. |
| 10 | `signer.allow-join`, `signer.socket-operations` | Signer JSONL audit at `WWAA_AUDIT_LOG` (stdout JSON audit lines are a fallback) and node `GET /inspect/v1/flow?limit=500` through `inspector`; requires `action_intent_digest` and `mandate_digest` on signed `SIGN_WWAP_ENVELOPE` entries, joins to ALLOW by action digest, checks DENY/INDETERMINATE and counts, and validates socket/op pairs. An `INDETERMINATE` / `PENDING` / `UNKNOWN` / `EFFECT_UNKNOWN` entry with `signer_invoked` true is the ruling-23 lost-ack record of a gate ALLOW and joins as ALLOW. | The node flow does not expose mandate digests, so mandate presence is checked but its value is not joined. More than 500 flow entries are outside the bounded read. Logs can be truncated or tampered with by a compromised service; this probe does not verify the audit hash chain. Zero events proves only the empty case. A ledger `REJECTED` recorded after signing (`DENY` / `DENIED`, `signer_invoked` true, next to a `SIGNED` audit) is still reported as a DENY; telling that apart from a signer refusal needs reason codes the flow row does not carry. |
| 11 | `pages.trusted-content`, `pages.same-origin`, `pages.security-headers`, `pages.inspector-get-only`, `pages.inspector-read-only`, `pages.console-write-guards` | Bounded same-origin GET crawls from all seven published start pages. Crawls follow same-origin 301, 302, 303, 307 and 308 Location headers. Same-origin redirects are followed and cross-origin redirects fail. An application page may use `<a href>` to the inspector or owner-console origin; the owner console may not, and every other URL attribute stays same-origin. HTML elements/attributes, CSS `url()`, CSP/framing headers; non-GET methods on committed inspector routes; ledger checkpoint before/after crawling; console POSTs that each break one guard: missing, foreign and null Origin, missing CSRF, and a missing or wrong approval code, plus a checkpoint comparison. The code is the text shown to the owner, not the empty input. Origin and CSRF cases send decision=decline so a broken guard cannot ask the cold device to sign. The console permits no script; the inspector permits only the same-origin `/static/vendor/htmx.min.js`, with no inline body, handlers, `javascript:` URLs, or other script origin. `pages.trusted-content` and `pages.same-origin` then GET every same-origin `<script src>` on those crawled pages. The response must be HTTP 200, and the UTF-8 body sha384 must equal a `sha384-` token in that tag's `integrity` attribute; a tag with no sha384 token fails. Every page whose script filename is `htmx.min.js` must include an `htmx-config` meta whose JSON sets `includeIndicatorStyles` to false. htmx reads the first such meta. The guest app also sets the flag in `apps/wwaaa_client/wwaaa_client/static/htmx-config.js`; the meta is the uniform marker, because the CSP forbids the inline style htmx would insert and the crawler runs no JavaScript. | The 20-page-per-origin crawl is not exhaustive and HTML parsing is not a browser execution engine. No JavaScript is executed, so a matching meta does not prove a later script left the flag false. A matching sha384 shows the fetched bytes equal the declared digest, not that a browser ran the file. The digest is of the UTF-8 body from the loopback fetch, which matches the file bytes for UTF-8 assets such as the vendored htmx file. A constant checkpoint shows no ledger head change during that crawl, not that no other state changed. Without `--seed-approval`, console write tests need a pending approval card and stay `NOT_RUN` when the inbox is empty. With `--seed-approval`, and only when no card is already pending, the probe POSTs one OBSERVE mandate request from `turnover-oracle-app` to `maya-node` (expiry is the principal watermark plus 168 epochs) and then declines it. That mutates Maya's approval inbox and the owner console; the decline does not touch the ledger. The committed inspector snapshot describes mesh `/inspect/v1/*` routes, not its HTML route table. |
| 14 | `hooks.disabled`, `hooks.enabled-network`, `hooks.enabled-auth`, `hooks.clock-backward`, `hooks.clock-journal`, `hooks.banner-enabled` | `WWAA_DEMO_HOOKS` in running containers; hook TCP/HTTP responses from harness and non-harness containers; missing-token and unknown-hook calls; zero-hour (backwards) and one-hour forward clock calls; `CLOCK_ADVANCE` journal counts; inspector banner. | Enabled-only probes are `NOT_RUN` while hooks are off. Clock probes intentionally mutate demo time when explicitly selected on a hooks-enabled stack. The advance POST allows 45 s for a real ledger block (two of three validator signatures); other snippet reads stay at 3 s. Journal comparison is bounded to 200 matching events and does not prove unrelated hook behavior. |
| 15 | `amounts.node-values` | Crawls app pages for amount markers, following same-origin 3xx Location headers. A cross-origin Location is a finding. Fetches each marked node route from inside that app with its own token, resolves the marked JSON pointer to a `<field>_display` string, and compares visible/marker/node strings exactly. | An app whose crawled pages are complete, contain no markers, and contain no ruling-17 amount text (`digits.digits` with six fractional digits, optional asset code) is recorded as "shows no amounts" on the PASS detail. That text outside a marker is a failure. A crawl error or a truncated crawl that found no markers stays `NOT_RUN`. |

## Amount marker contract

An amount element carries `data-wwaa-amount` (the node-supplied display string),
`data-wwaa-node-route` (a concrete committed Local Agent API path, or exactly `GET ` plus
that path, with no query string or fragment), and `data-wwaa-node-pointer` (an RFC 6901 pointer
to that display string in the route response). A plain path is read with GET. Any other
method fails the check.
Its exact visible text, after removing surrounding formatting whitespace, must equal both values.
Example:

```html
<span data-wwaa-amount="400.000000 KNC"
      data-wwaa-node-route="GET /agent/v1/balances"
      data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span>
```

The probe never parses or reformats a number. The pointer's final field must end in `_display`;
the node formats that string and the app renders it verbatim, as ruling 17 specifies.

## API capability classification

The API snapshot's `read` routes are data reads, `draft` routes create unsigned requests or proposals,
`ingest` captures Episodes, and `sealed.open` requests sealed delivery through the node's scoped API.
None grants raw signing, promotion commit, ledger write, or key reading. A missing/new capability or
a route naming those purposes fails `listeners.capabilities`. The detail line lists every classified
method and path. Mesh owner, inspector, ledger, border, and hook snapshots are separate surfaces and
are not silently treated as app capabilities.
