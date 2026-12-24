# Act 1 on a phone-sized screen

> **Note on amounts (23 December 2026).** This record shows the amounts of its day. Since this date the damage hold is also funded through its 24-hour claim window (ruling 20), so its carry and lien, and every total that contains them, are slightly higher. `tests/fixtures/contract/golden_numbers.json` holds the current figures.

On 19 December 2026, the browser check used Chromium 159.0.8154.6 with a 375 × 812 CSS pixel
viewport, mobile layout, touch enabled and a device scale factor of 1. This was an emulated
viewport on a Mac. It does not cover a physical phone, Safari or assistive technology.

## What the browser showed

The first pass visited 40 page states. The touch walk then used the 50 narrative actions, the
two inbox and two approval-card views within those actions, and a separate corrupted-vote
check. All 55 walk states fit the viewport with no horizontal scrolling. The browser made
304 requests during that walk. None went outside the local origins, returned an HTTP error
or raised a page exception. Counts include repeat visits and background updates.

| Interface | Initial visits | Walk states | Final visits | What was checked |
|---|---:|---:|---:|---|
| Guest | 6 | 23 | 8 | Search, listing, quote, mandate, agent, wallet, trips, sealed delivery, checkout and both receipts |
| Host | 5 | 16 | 5 | Listing editor, calendar, modules, stays, observation, release and earnings |
| Owner | 1 | 6 | 1 | Inbox, verified card and signed decision for Alex and Sam |
| Demo control | 1 | 6 | 1 | One-shot acknowledgement loss, clock advances and journal |
| Inspector | 17 | 4 | 23 | Accounts, journal, blocks, verification, effects, hooks, fee lookup and flow and memory views for four nodes |
| Nomad | 9 | 0 | 9 | Landing, import, mandate, search and stay pages including access, checkout, dispute and receipt |
| Publisher | 1 | 0 | 1 | Landing page |

Both approvals succeeded. The guest locked 500.391598 KNC, saw an unknown status and
reconciled the same booking. Sam opened the sealed code. After checkout and co-signing,
Alex received 400.000000 KNC. After the release, the guest receipt showed 100.033558 KNC
returned and a net cost of 400.179054 KNC. The inspector rejected the altered body of block 7.
Verification of the original succeeded again. The read-only audit matched all 108 journal
transactions and 33 postings across eight checkpoints.

The walk exposed a quote that briefly showed the waiting page after the host issued it.
Refreshing the guest's read view showed the pinned quote. The script now refreshes only
while that message is present. The walk also caught an 18-pixel journal disclosure on the
control page and a stale request for the host to co-sign after settlement.

## Recheck after fixes

A second, newly built project completed the one-command demo. The final browser pass inspected
48 states and 499 rendered controls across all seven origins. Every measured target was at
least 44 × 44 CSS pixels. All 48 document widths were 375 pixels, with no horizontal overflow
or clipped controls. All 162 requests stayed local and there were no HTTP or script errors.
The control journal now has a full-height disclosure target, and the final guest receipt no
longer asks for a co-signature. Automated tests also cover refreshing the original checkout URL.

The inspector identified and rejected one corrupted vote. The other two votes met the threshold,
so the checkpoint remained final. The altered body failed verification. The unmodified record
passed after each check.

## Repeat the check

1. Start a fresh project with `make demo-web RUN_ID=mobile`. Use only its seven printed origins.
   Give each role a separate browser context and use the same tab when returning to a role.
2. Turn on network recording before navigation. Keep the log across page loads. Check all requests
   including styles, scripts, redirects and background updates against those origins.
3. Visit the pages below, then follow the five steps in the [walk](../../README.md#walk-act-1-yourself).
   Include both owner approval cards, the lost acknowledgement and the two clock changes.
   The individual actions and expected wording are in `scenarios/narrative/act1.json`.
4. After each page loads, check the document scroll width against the viewport. Look for clipped
   content and horizontal scroll within containers. Measure rendered links, buttons, disclosure
   controls and form fields against a 44 × 44 CSS pixel target. Include controls below the fold.
5. Inspect the latest block, try the two altered copies and verify the original again. Revisit the
   pages with the completed booking. Run `make audit RUN_ID=mobile` before removing the project
   with `make demo-down RUN_ID=mobile`.

## Scope

The checks cover Act 1 and the other published navigation pages. A populated import bundle,
dispute, oracle and royalty allocation require later scenarios. A separate probe of a nonexistent
import bundle returned an HTTP 404 error response. It is excluded from the page counts.
No owner confirmation codes, access codes, tokens or private keys are included in this report.
