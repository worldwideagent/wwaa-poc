## Audit K5 - Requirement coverage

Read: appendices A to N, Q, V, X, Review S and the checklist (rows R-nnn). Not visible at finish: Appendix P, Reviews T and U, so R8 is unchecked against Review T. "User n" is direct requirement n.

### 1. Requirements unmet or contradicted

| ID | Where | Contradiction or gap | Ruling (basis) | Text to change |
|---|---|---|---|---|
| K5-01 | R-062, R-095 to R-097 vs I | `make setup`, `make web`, `scripts/run_demo.py`, root compose, pyproject, Dockerfile and three root documents have no definition or owner | Brief, limited by user 3: add targets and shim (runs in the runner container); root `docker-compose.yml` is `include:` only; no root Dockerfile (S-05) | I rows 0A, H1, X1; new E row |
| K5-02 | R-102, user 2 vs G.1, G.6, J, I | Inspector answers only as `inspector.localhost:8080`; Maya's app has no UI, though I plans four | Brief: inspector also allowlists `localhost:8080`. User 2: one screen at `maya.localhost:8084` | G.1, G.6; J |
| K5-03 | R-085, R-108 vs G.5, K.0, M.2, S-16, I, H.4 | Inspector POSTs drills (G, K, M) or is GET-only (S); runner, clock and fault-hook APIs unowned; paths differ in I, H, K, S; UI form untested | User 3, 5: `scenario-runner` container with frozen `harness.v1` contract; buttons post to its origin; S-16 directory split; `tests/{protocol,e2e}/redteam/test_rtN.py` plus `test_drill_buttons.py` | I 0B, W4; G.1, G.5; H.4; K.0; M.2 |
| K5-04 | R-051 vs C.5, G.5, H.2, J | "3-of-3" exists only as N.3's late third signature | Brief: adopt N.3 rule 5; block shows `3-of-3` or `2-of-3`; test both | C.5; G.5; H.2; J |
| K5-05 | R-006, R-011, R-012, R-109 vs H.2, I, E | No FrodoKEM or NIST SHAKE256 vector; mechanism probe only in the smoke tool; fallback undecided | Brief: vendored vectors (SHAKE256, ACVP sigVer, labelled FrodoKEM regression); services abort on a missing mechanism; no `slhdsa` fallback (LGPL per X) | H.2; D.1; new E row |
| K5-06 | R-029, R-030 vs D.1, N.4 | No keys for the two upstream contributors; N budgets six cold roots, D names three | Brief (R7 settles accounts only): ceremony creates 128s and 128f keys for each and pre-signs their 60/40 acceptance | D.1, D.2; L.8; N.4 |
| K5-07 | R-032, R-033 vs D.5, A.2, J, K, Q.3, G.3 | Four of the brief's seven action names and all its mandate field names appear nowhere; J, K, Q invent others; G.3 shows three actions, J four | Brief, limited by user 3: frozen action registry with the seven names plus generic kinds; cleaning scope as a purpose string (S-15); field map in D.5 | D.5; A.2; J; K.3, K.7; G.3; new E row |
| K5-08 | R-063, R-071, R-078, R-086 vs J, Q.3, B.3 | Listing title, module title, `wwap://maya/turnover-verifier-v1`, waiver label absent; injection string abridged | Brief: verbatim strings in app fixtures; URI aliases the grant digest; `test_brief_strings.py` | J; Q.3; B.3 |
| K5-09 | R-056, R-060, R-076, R-083 vs J, C.2, C.3, E-08, E-09, H.4, L.8, K.7 | J refunds 25/25 (V: 50); commons leg flat 200,000 (V: 62,350 after 137,650 decay); brief's commons account names absent | Brief: Sam gets 50. R2, R4: reserve = max(0, 200,000 - D); name Human_Continuity_Endowment, Audit_Reserve | J Act 3 step 9; the other seven |
| K5-10 | R-054, R-088, R-091, R-092 vs C.2, C.7, E-07, H.4, K.4, K.5, K.6 | Holds and bonds exempt; C.7's 582.637378 is 0.1% a day, not 4% a year; K.6 forfeits the whole lien; K.4 leaks a second delegate; K.5's watchtower issues the finding | R2, R3 overrule. RT5: day-59 loss 66,657,639 equals idle control; at hour 1,440, 67,783,644 against passive 67,783,642 (my arithmetic). RT3 per D.2 (brief) | all seven |
| K5-11 | R-017 vs D.3, F.4, M.2, A.5 | Socket 0600 (brief), 0660 (M), group 10020 (D); A.5 runs KEM in the node | Brief: 0600, signer and node broker share one uid (else register 0660). R6: decapsulation only in the signer | D.3; F.4; M.2; A.5 |
| K5-12 | R-024 vs Q.4 | Live mode needs host Ollama through a bridged gateway | User 1: Ollama container on internal `guest-llm`, model from a pre-filled volume | Q.4, Q.7 |
| K5-13 | R-023, R-113 vs N, H.1, I | Cold demo 45 to 92 s; 128s cap 14 (H) or 23 (N); wall-clock asserts required (H), banned (I) | Brief: timers only in the two Makefile wrappers; demo asserts the warm narrative and prints both figures; N.5 caps; warnings are errors | H.1; I; N.5 |
| K5-14 | R-048 vs A.2, B.3, J | Encoding unstated; manifest lacks term_cids, receipts, KEM reference; reseal has no wire type | Brief: JCS JSON; add the three fields and `access.reseal_request`; five-parts test | B.3; H.4 |
| K5-15 | R-052, R-058, R-106, R-114 vs H.2, G.5, C.8 | No test refuses a bondless quote or short bond; inspector shows 128s only; no audit command | Brief: two tests; 128f rows with Verify; `python -m wwaa_ledger.audit` closes `make demo` | H.2; G.5; C.8 |

### 2. Requirements the rulings change

| Brief | Ruling | Register entry needed |
|---|---|---|
| Closed-form index, integer shares, whole lien forfeited, exact 60-day loss (R-054, R-061, R-092) | R2 | Iterated hourly index, {booked, ref}; only swept decay leaves the lien; day-59 equality plus hour-1,440 check. Rewrite E-07, which says the opposite |
| Superlinear automatic slashing (R-053) | R3 | No formula; evidence, validators' finding, freeze, later capped slash; amend E-11 |
| One 600 KNC mandate (R-065) | R5 | One per booking: booking 2 needs 410.321110, 199.820946 remains |
| Lock service in host app (R-101) | R6 | Sealing in node, decapsulation in signer |
| One dashboard, Tailwind or React (R-102) | R8 | Edge proxy, per-UI origins, htmx, GET-only inspector |
| Block per event; 60 s (R-023, R-051) | R9 | Finality batches; test-only 128f logic profile; warm-only timing |

### 3. The five direct requirements

| # | Strongest executable check | Sufficient? |
|---|---|---|
| 1 Containers | S rule 7 (compose parse, TCP probe matrix) | No. F.3, M.5 still put apps on `edge` (R8 overrules); add `only_edge_proxy_non_internal` and a Makefile-recipe lint; K5-12 |
| 2 Mobile app on protocol | H.3 `viewport_meta`; S rule 6 (UI amounts equal node values) | No. I's 375x812 check is a reviewer, not a test; add a CSS lint or opt-in headless-browser container |
| 3 Boundaries | F B4 image probe; F.2 contracts with B9 canaries | Nearly. Add the harness plane (K5-03), ban all `hashlib` in apps (S rule 4), contracts for X's `wwaa_verify2` |
| 4 SPINE-BOM | H.2 `spine/test_bom.py`; L.11 items 9, 10 | In-process yes. Add a stack assert that the Act 2 receipt carries BOM r1 and survives import; freeze L.7 over A.4's differing shape |
| 5 Crisp interfaces | I `make contracts-check`, `check_ownership.py`; A.7 drift test | Mechanism yes, inputs no: OpenAPI filename (A.7, F.5), bundle paths (A, J, L), volume names (D, F), reason codes (A, K, Q) differ; freeze in 0B |

### OPEN QUESTIONS
1. Is a warm-stack 60-second `make demo` acceptable, given N's cold estimate?
2. Ollama in a container (RAM, model pre-pull), or host Ollama as a stated exception?
3. Keys for the two upstream contributors, or keyless ledger-only accounts?
4. Second client: X option (a), or (b) with three more work packages and a container? May the UI exit drill only fence, leaving the container stop to `make demo`?
5. Fourth mobile UI for Maya, or a headless turnover-oracle-app?
