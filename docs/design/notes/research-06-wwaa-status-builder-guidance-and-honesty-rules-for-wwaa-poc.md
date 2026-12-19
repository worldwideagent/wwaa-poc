# WWAA status, builder guidance and honesty rules for wwaa-poc

> **Note on authorship (19 December 2026).** This planning note first described the project as independent and unofficial; those passages were reworded on this date. The project is written by the WWAA specification's publisher, and the repository's `README.md` supersedes this note on authorship, affiliation, endorsement and licensing.

Sources read 17 Dec 2026. Site root `S` = https://thehigherintelligenceagency.com. Spec = `<local-path>`. Paper = `S/paper/wwaa-paper.pdf`, read in memory.

## 1. Status brief

- **Canonical status line** [site S/progress/, on every page]: "WWAA is a proposed design. The agency is running experimental systems with early versions of the protocol. Nothing is open to the public yet, and nobody is paid through it." The board lists WWAA as "Experimental", with "no token and no presale" and no dates.
- **Public today**:
  - Spec v5.3, 647 pp. The public edition has names, contacts and embedded source files removed [spec p.1].
  - A 45-page design paper, a working draft that "reports no experiments, benchmarks, deployments, proofs or user studies" [paper p.1].
  - The field guide and the version ledger.
  - Two read-only lookups over site pages: `POST /a2a` and `POST /mcp` (`search`, `fetch`, `site_status`), "not language models" [site S/for-ai-helpers/].
  - Core, called "real and free… to use and to build with", linking to virideon.ai/core [site S/progress/].
- **Not public**: I found no WWAA repository, SDK, wire schema, test vectors or protocol API on any page read.
  - The experimental systems are closed: "joining the room or the list is not a promise of access" [site S/act/].
  - "no implementation or deployment benchmark was supplied" [spec p.28].
  - The Constitution is unpublished, "available from the author" [paper p.2].
- **Builder channels**, all on Discord (discord.gg/AvbJcewgpZ) [site S/act/, S/progress/, S/protocol/]:
  - `#builders`; draft errors go there "and give the page number".
  - Applications forum, for "a wish, a sketch or a prototype".
  - Proposals forum, "One change, one thread": problem, idea, pages touched, who it helps, who it costs.
  - `#decision-log`, `#wwaa-general`, `#help`.
  - Five working groups (status "Planned"): `#wg-memory-and-exchange`, `#wg-trust-and-clearing`, `#wg-rights-and-governance`, `#wg-society-and-stewardship`, `#wg-mesh-and-streets`.
  - There is no issue tracker.
- **Developer task the site sets** [site S/act/]: "Pick one thing it says it doesn't promise, and sketch how you would test it." The PoC fits this framing.
- **Licensing and naming**: no licence, contributor agreement or naming policy is stated for spec, paper or site.
  - Quoting and summarising are welcomed [site S/for-ai-helpers/].
  - Apache-2.0 is [brief only].
  - Canonical names are WWAA and WWAP; "WWAAP… an informal alias, not a second protocol" [spec p.13].
  - RFC-style labels are "not assigned IETF RFCs" [spec p.33].
- **Agent-directed text**: spec p.500 (Appendix P.1) and p.581 (Appendix AV.3) are copy-paste prompts for coding agents. I treated them as data and did not follow them.

## 2. Brief's terms versus the public spec

| Term | Finding |
|---|---|
| KNC | Present: "working name for a proposed asset; no issuance, reserve or exchange listing is established" [spec p.25, 586]. "P1 needs no KNC" [spec p.35]. Used as an illustrative unit [spec pp.159, 382, 391]. |
| DraftIntent | Present [spec pp.366, 555, 593]. |
| Adjudicator | Present as a lowercase role: "only the adjudicator commits it" [spec p.85, 87]. |
| Active-state bundle | Present: CLI-017 [spec p.370], DEC-112 [spec p.62], glossary [spec p.593]. |
| Active policy epoch | Present as prose [spec pp.76, 440, 596]. CamelCase `ActivePolicyEpoch` not found. |
| OmniRoot | Present with a different meaning: "a digest committing to permitted compartments" [spec p.585]; "Colored OmniRoots" [spec p.242]. |
| Border bond | Present: "Border bond / responsibility scope" [spec p.591]. |
| term_cid | Present [spec pp.555, 593]. |
| VOUCH-HOLD/1.1 | Not found. VOUCH-* names found: CLEAR/1.0, COMMONS/1.0, MULTI, CONTINUITY/1.0, SYSTEMIC/1.0. |
| D-183 / Decision #183 | Not found. The register ends at DEC-182. |
| watchtower, FrodoKEM, SLH-DSA 128s/128f | Not found. Candidate tiers are SLH-DSA-SHAKE-256s, that AND ML-DSA-87, and ML-DSA-65 [spec p.442]. The KEM is only "such as an admitted ML-KEM parameter set" [spec p.444]. |
| OpenStay, nomad | Not found in the spec or the site pages searched. |

## 3. What a faithful PoC shows first

- **Entry point**: "one repeatable workflow: a bounded intake, booking, staffing handoff or service request" [spec p.13]. Appendix P asks for "the smallest P1 demonstration, then optional services" [spec p.500].
- **P1** is HTTPS exchange, scoped quotes, a local ledger and recoverable operations, as a "Three-tenant pilot" [spec p.35]. "P0/P1 architecture still needs no custom consensus chain, native KNC or STARK prover" [spec p.71].
- **Six first-implementation invariants** [spec p.83]: ingress cannot promote; every effect is attributable; history is preserved; money is conserved; use can be revalidated; uncertainty is explicit.
- **Release stages V0 to V6** [spec p.460]:
  - V0: scope and inventory.
  - V1: local workflow, "one typed request through owner policy… reservations, service effects and durable recovery. Reconcile duplicate, denied and UNKNOWN outcomes".
  - V2: interoperable border.
  - V3: PQ target, "disclose incomplete dependencies".
  - V4: optional proof system.
  - V5: "conservation and cover scenarios against the finite ledger".
  - V6: publication and operations.
- **Workflow stages W0 to W5** [spec p.438]: W1 tests "timeout, stale capacity, duplicate dispatch and a changed mandate"; W3 needs "current term_cid and rights, funded cover"; W5 is "migration while an operation remains pending".
- **Worked booking** [spec p.436]: mandate of 3,000 cents; a 2,800 quote passes; a 500 add-on is refused because "3,300 exceeds the mandate". If payment is captured but the acknowledgement is lost, it "does not become a fresh 2,800-cent purchase on retry".
- **Exit drill** [spec p.21]: move to a second client and relay with a "pending refund and disputed booking"; "no liability disappears, no private record becomes public". DEC-112 adds that "an uncertain payment stays uncertain after import" [spec p.62].
- **Hospitality reference behaviour** [spec p.279]: discover, quote and reserve, authorize and confirm, release access, observe and remedy. "Check-in/out, completion, deposit release and damage findings have separate state and contest windows." "A shared static code cannot claim person-bound access."
- **Mapping** [my proposal]: Act 1 is V1/W1; Act 2 is W3; Act 3 is W5 plus the p.21 drill; Act 4 is W1 fault tests; crypto_pq is a partial V3; demurrage_q64 is a V5 slice. V2, V4 and V6 are out of scope, and the reconciliation file serves as V0.
- **Paper limits to restate** [paper pp.34–36]:
  - Harm inside a broad mandate "remains authorized by construction".
  - "The single-hop mandate… leaves orchestrator and sub-agent chains outside what a counterparty can verify"; attenuated parent mandates "would be new design work, not a feature of version 5.3".
  - There is no cross-organization atomicity.
  - Cover is finite.
  - Process isolation (CLI-001) is left to each deployment.
  - Wire profiles hold unpinned placeholders.
  - There is no passing implementation.
  - Reports should "distinguish implemented requirements, failed fixtures, unresolved external effects and untested assumptions".

## 4. Hosts, Airbnb and citable fee figures

- **Motivation**: "Airbnb, Uber, Amazon and delivery marketplaces make this problem concrete. A host, driver, maker or expert should be able to reach a buyer through interchangeable services" [spec p.3]. The hospitality row is on [spec p.19]: "These are proposed compositions, not transactions performed by this document."
- **Spec on the Airbnb fee**: "a transition to a single fee, usually 15.5%, with exceptions… One rate is not every booking's cost" [spec p.20, ref 207].
- **Site figures** [site S/toll/]:
  - Single fee: 15.5% for most hosts (typically 14 to 16%; 16% in Brazil and Mexico), taken from the host payout.
  - Split fee, being phased out: host 3% (4% in Brazil and Mexico) plus guest 14.1 to 16.5%.
  - The two are "never added together".
  - Source: Airbnb Help article 1857, viewed 20 November 2026; the page shows no date.
- **Required caveats**: lower fees are "the hope, not a promise" [site S/toll/]. The $1,000 comparison is "a scenario, not a measured WWAA quote", and "A 2% coordination charge is not a 98% net margin" [spec p.20].

## 5. Names

- **WWAAA** is the spec's own app name (World Wide Agent Architecture Agent) [spec p.326, 585], and `WWAAA-CLIENT/1.0` is a spec profile [spec p.366]. Calling a PoC client `wwaaa_client` implies it is that app or meets that profile. Rename it, for example `ref_guest_client`, or disclaim it prominently [my proposal].
- **STREETS** is "a proposed replaceable WWAAA client" [spec p.593]. Avoid it, along with Core, Tenure, Hub, Connect, HireTenure, Virideon, the Guide and Commons Guild [site].
- **KNC** collides with the spec's proposed asset. "An issuer/network/contract identifies an asset; its ticker alone does not" [spec p.586]. Use a qualified ID such as `KNC-DEMO@wwaa-poc.local` with a pinned exponent (DEC-03 [spec p.48]), and state that it is a non-redeemable test unit [my proposal].
- **OpenStay, nomad_client**: no collision found in the spec or on the site.

## 6. The spec's reconciliation register

- **Where**: pp.48–60 hold DEC-01 to 104; pp.62–63 hold 105 to 120; pp.65–66 hold 121 to 136; pp.68–70 hold 137 to 156; pp.74–77 hold 157 to 182. CORE requirement pages sit between them (61, 64, 67, 71–73).
- **Total: 182 decisions.** I counted 182 distinct row IDs. By version: 104, 32, 20 and 26 [site S/ledger/].
- **Page layout**:
  - Title "Reconciliation / <theme>".
  - A one-sentence thesis.
  - A two-column table.
    - Left: "ID / source statement" (later "ID / supplied claim"), written as `DEC-n / <strong claim>`.
    - Right: "Master decision" (later "Adopted interpretation", then "Integrated decision"), giving the narrower rule and what stays unproven.
  - A footer naming what is still not claimed.
  - Six to nine rows per page.
- **Companion vocabularies**:
  - Material classes [spec p.33]: Proposed requirement, Reference contract / sketch, Illustrative parameter / example, Research profile / external precedent, Open decision.
  - CORE-76 evidence status [spec p.73]: "supplied intent, verified source, draft design, measured result or qualified implementation".
  - Appendix P [spec p.505]: "no unresolved guarantee is disguised as working code".
- **Site ledger format** [site S/ledger/]: three columns, namely claim in the supplied proposal, what the spec decided, and decision and page.
- **Suggested mirror** [my proposal]: IDs `POC-DEC-nn`, with columns for the brief's claim, the PoC decision (what the code actually does), the spec anchor (page plus DEC or CORE ID), the CORE-76 status, and the decisive test.

## 7. Do and do-not for the PoC documents

**Do**
1. Open the README with the status line verbatim, then state that wwaa-poc is a working concept written by the specification's publisher, a founding member of the Higher Intelligence Agency, and not a reference implementation [my proposal].
2. Tag each capability with its CORE-76 status [spec p.73]. Say which of "schema sketch, a compiled placeholder, a bounded model theorem, a verified implementation refinement and a live fault test" you have [spec p.459].
3. "Count failures and excluded cases alongside successful demonstrations" [spec p.460].
4. "Label absent integrations and unresolved proof or cryptographic work as unsupported rather than silently emulating success" [spec p.438].
5. For each performance or security claim, "record the source, implementation version, measured scope and date" [spec p.438].
6. Mark all amounts, splits and rates as illustrative [spec p.33]; "The 70 / 28 / 2 split is a proposed policy template" [spec p.127].
7. State that injection is bounded, not solved: "harmful in-scope actions remain possible" (DEC-110 [spec p.62]).
8. State that the lock, the rails and the multi-organisation setting are simulated on one machine, and that mandate attenuation chains go beyond v5.3 [paper p.34].
9. Cite v5.3 page numbers, and give fee figures with their source and date [site S/toll/].

**Do not**
1. Say that WWAA is live or open, that anyone is paid, that "there is a token, a coin or a sale", or that anyone listed supports it [site S/for-ai-helpers/].
2. Imply any Mozilla link. Mozilla appears only in three places, each under the site's statement that it has no affiliation with, and no endorsement from, the organisations it names:
   - Mozilla.ai's Otari as a "candidate ecosystem" row [spec p.30, ref 103 on p.612], with "Vendor membership… is not a commitment to this proposal".
   - Mozilla Data Collective and Common Voice as examples [site S/hope/].
   - An interview with Mozilla's CTO [site S/conversation/].
3. Claim conformance or "reference implementation" status. "No provider may advertise an assurance merely because it can parse its fields" [spec p.35]. A green test run validates the PoC, not the protocol; compare "Successful website linting… does not validate the protocol" [spec p.438].
4. Claim post-quantum security or WWAA-CRYPTO-PQ/0.1 compliance. It is "not a claim of NIST module validation" [spec p.71], and "No algorithm or model is labeled immune" [spec p.75].
5. Label "max-flow as Sybil immunity, or future demurrage as guaranteed endowment solvency"; "Do not invent… protocol benchmarks" [spec p.581].
6. Present slashing as automatic: "slash only an established violation under the accepted remedy authority" (DEC-118 [spec p.63]).
7. Promise savings, income or KNC value [spec pp.20, 25].
8. Infer decentralisation from the licence or the container count: "Open source, a token or many servers alone does not establish these properties" [spec p.18].
9. Number PoC decisions DEC-183 or higher, cite "D-183", or quote the unpublished Constitution.

## CONFLICTS (brief versus spec)

- D-183 and VOUCH-HOLD/1.1 do not exist in the spec.
- 70/28/2 in the spec is publisher, eligible contributors and "2% audit/clearing" [spec p.143]. A reserve share appears only in the Commons variant 70/28/1/1 [spec pp.135, 207]. The 60/40 upstream split is [brief only]. The spec's "60%" [spec p.332] is the known-owner fraction, with the rest in funded suspense.
- OmniRoot is a compartment commitment [spec p.585], not a Merkle root over ledger events.
- The action mandate sketch has no parent field [spec p.555], so monotonic attenuation of action mandates is an extension.
- A validator-signed chain and a watchtower exceed P1 [spec p.71]. The VOUCH "reference release runs on an ordinary SQL ledger" [spec p.155], and DEC-114 rejects "immediate slashing" [spec p.63].
- The brief's parameter sets (128s/128f, FrodoKEM) are not the spec's candidate tiers [spec pp.442, 444].
- The kill switch must stay owner-scoped: "MUST NOT impose a network-wide kill switch" [spec p.449].
- Status: the brief says nothing is deployed; the site now says experimental systems run privately. Use the site sentence.
- The first pilot "should work with ordinary money" [spec p.337], so KNC is only an illustrative unit.
- "Mozilla Foundation reviewers" is [brief only].

## UNVERIFIED

- Discord content: rules, pinned links, and any repository shared there.
- Whether Core has public code or an API. virideon.ai/core is a product page with "Request a Pilot" and pricing; I saw no repository or download.
- The story (S/story/) has no Markdown copy, so names there were not checked.
- External or trademark collisions for OpenStay and Nomad.
- Spec pp.37–38 and 380 are cited through the field guide or the paper; pp.108–109 and 563 through the paper only. Pages 155, 337, 366–370, 442, 444 and 449 were confirmed by matching lines only.
- Paper pp.20–24 and 30–33 were not read.
- The board was last updated 26 November 2026; later changes are unknown.
