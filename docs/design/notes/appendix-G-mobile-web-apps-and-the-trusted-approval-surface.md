## Appendix G - Mobile web apps and the trusted approval surface

### G.1 Which UI belongs to which plane

| UI | Plane | Origin (loopback) | Package | Constraint |
|---|---|---|---|---|
| Guest app | Application | `guest.localhost:8081` | `apps/wwaaa_client` | SDK only, no keys [user] |
| Host app | Application | `host.localhost:8082` | `apps/openstay_host` | same |
| Nomad app | Application | `nomad.localhost:8083` | `apps/nomad_client` | separate codebase [spec p.371] |
| Owner console | Protocol | `owner.localhost:8090` | `protocol/services/owner_console` | only place approvals render or sign [spec p.368] |
| Inspector | Protocol | `inspector.localhost:8080` | `protocol/services/inspector` | keyless, no ledger writes |

Distinct `*.localhost` hosts because cookies ignore ports [poc]. No template, CSS or middleware is shared across planes; a boundary test enforces it [user].

### G.2 Screens (bottom nav, 44 px targets, 16 px text) [brief]

- **Guest** (Search, Trips, Agent, Wallet, Me):
  - G1 search by coarse region and dates, chip "shared: region only" [spec p.279]
  - G2 listing
  - G3 quote: 400 + 100 hold, `term_cid`, expiry, host fingerprint [spec p.369]
  - G4 draft beside gate decision (ALLOW, DENY, INDETERMINATE, NEEDS_APPROVAL), reason codes, budget meter, signer-call count from the node [spec pp.367, 555]
  - G5 trip timeline [spec p.431]
  - G6 door code
  - G7 receipt, royalty split, SPINE-BOM revision and completeness label [spec p.224][user]
  - G8 dispute; G9 move my stay; G10 mandate
- **Host** (Listings, Calendar, Stays, Modules, Earnings):
  - H1 listing editor; H2 calendar
  - H3 stay inbox (webhook decisions answered as unsigned drafts), telemetry simulator
  - H4 modules: ingest (shown "captured, not promoted"), request promotion [spec p.87]
  - H5 earnings, bond
- **Nomad** (three screens, no nav):
  - N1 import with completeness report [spec p.556]
  - N2 active stay, read-only until it holds the writer fence [spec p.370]
  - N3 resolve dispute

### G.3 Acts on the phone

| Act | App screens | Owner-console card |
|---|---|---|
| 1 | G10, G1 to G7; door code tap-to-reveal, `no-store`, `hx-history="false"` | MANDATE_ISSUE: 600 KNC, three actions, 7 days, training denied |
| 2 | H4; G3 hold waived; G7 shows 10 = 7.0 + 2.8 (1.68 + 1.12) + 0.2 from postings [spec p.127] | PROMOTION_APPROVAL |
| 3 | G8 (50 frozen, rest free [spec p.378]); G9 download; N1 upload; N2; N3 | CLIENT_REBIND, writer fence |
| 4 | Payload shown as plain text in G2; G4: DENY, signer calls 0; others as status rows (INDETERMINATE "nothing sent"; bond "finding pending", no instant slash [spec p.163]) | EPOCH_BUMP |

### G.4 Trusted approval surface [spec p.368]

- **Handoff:** broker returns `approval_request{digest}` [spec p.555]; the app shows a top-level link to `owner.localhost:8090/approve/<digest>` and polls. The digest is the only app-supplied input; the return link comes from a console allowlist, never a query parameter [poc].
- **Pipeline:** fetch canonical bytes from the principal's node; recompute SHAKE256-512; strict schema parse; verify `term_cid`; render a fixed template from typed values; on confirm, re-verify and pass the same bytes to the cold-root signer (CLI-008).
- **Card:** petnames beside key fingerprints and normalised endpoint; action, purpose; data scope; maximum charge and fees as exact integers with asset id and exponent; full `term_cid`; procedure digest; UTC expiry; policy epoch; exact bytes in `<details>`. Evidence: digests only, separate panel (CLI-011). Fifth card type: ACTION_APPROVAL.

| Terminal rule | Web adaptation [poc] |
|---|---|
| Escape control sequences (CLI-009) | Autoescape on, `\|safe` banned by lint; no JavaScript (`script-src 'none'`) |
| No OSC links, titles, clipboard, overwrite | No remote markup, images or links; static title; `frame-ancestors 'none'`; not installable, so the URL bar stays visible |
| Bidi, confusables (CLI-010) | `<bdi>`; non-ASCII in authority fields shown escaped with a warning; signed bytes untouched |
| Unsupported view blocks (CLI-012) | Unknown field, enum or grammar failure disables Sign |
| No synthesised approval | POST only; Origin check, CSRF token, SameSite=Strict |

### G.5 Inspector

- **Ledger:** T-accounts, integer units, sum-zero badge.
- **Flow:** draft, broker decision and reasons, signer called or not.
- **SPINE:** Episodes versus State and Procedures, derived status, BOM revisions [spec p.85].
- **Blocks:** 2-of-3 signatures, 7,856 bytes each; Verify re-runs liboqs server-side.
- **Royalty:** server-rendered SVG from postings.
- **Drills:** exit drill and six red-team buttons, sent to the scenarios runner.

### G.6 Web mechanics [poc]

- **Live updates:** polling is the baseline (`hx-trigger="every 2s"`, cursor; 204 = no swap, 286 stops). The inspector may add one SSE stream via native `EventSource`; htmx stays the only vendored file.
- **Every UI:** Host allowlist; Origin check on unsafe methods; session-bound CSRF token via `hx-headers`; `operation_key` per form for idempotent retries; CSP `default-src 'none'` plus self-hosted assets; `htmx.config.allowEval=false`.
- **Untrusted text:** SDK strings render autoescaped inside `<bdi hx-disable>`, length-capped, no Markdown or linkification, labelled "from host, unverified"; photos are local fixtures.
- **Accessibility:** landmarks, labels, visible focus, 4.5:1 contrast, state in words not colour, `aria-live="polite"` on polled regions, zoom never disabled.
- **Manifest:** static `manifest.webmanifest` per app; no service worker.
- **Real phone:** default is responsive mode on loopback; `adb reverse` for Android over USB; opt-in `deploy/compose.lan.yml` publishes only app ports on one named LAN address, with a "LAN demo, plain HTTP" banner; approvals stay on the Mac.

### OPEN RISKS

- Safari resolves `*.localhost` only from macOS 26 (WebKit bug 160504); this Mac runs 15.x, so use Chrome or Firefox.
- A shared `edge` network lets app containers reach the owner console; it needs one edge network per published service.
- The door code reaches the untrusted app in plaintext; an owner-console reveal is stricter but clumsier.
- Drill buttons need a scenarios-runner container absent from the fixed list.
- LAN mode is plain HTTP with cookies shared across app ports: test credit only.
