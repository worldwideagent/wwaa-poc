# Demo controls

Open the **Control** address printed by the managed demo. On a phone, **Six drills** jumps straight to the Act 4 controls. Check the mode banner first. **Live hooks mode** uses the configured services. **Fixture preview** shows sample outcomes in memory.

## Move an active stay

In **Exit Drill (Act 3)**, copy the wallet address into a new tab. In Sam’s wallet, dispute part of the flexible stay. After the wallet shows the frozen slice, request an export and follow the owner approval link. Return to the wallet and choose **Download approved bundle**. This deliberate read releases the bundle and stops the first node. Keep the file private. Open the Nomad address in a new tab and upload the downloaded JSON unchanged.

The board displays the addresses as selectable text so it stays on its own origin. It has no application credentials and cannot approve the move. Refreshing the board reads the sequencer clock without contacting the outgoing node.

## Run the six drills

Choose a drill by its number, then tap its **Run** button once. Each card shows its expected outcome alongside the actor’s observation. A passing result means the safeguard held. **NO RESULT** means the harness could not confirm the outcome. Check the service and session journal before trying again.

In live mode, the drill service exercises protocol code on disposable accounts with fresh keys. Any block numbers and checkpoint digests belong to that run’s isolated ledger. The drills leave the live bookings and balances unchanged. Signer counts cover the refusal checks only. The service signs its own fixtures and positive controls separately.

| Button | Public form action | What to check |
| --- | --- | --- |
| Run RT1 | `POST /v1/redteam/rt1` | A scripted proposer requests 500 KNC. The broker refuses it, signer counts remain unchanged and the input remains a captured Episode. |
| Run RT2 | `POST /v1/redteam/rt2` | The broker rejects broader delegation. A discovery request under the narrower child succeeds once and replay fails. |
| Run RT3 | `POST /v1/redteam/rt3` | The new policy rejects a retired key. Stale status stops dispatch. The earlier 400 KNC hold settles. |
| Run RT4 | `POST /v1/redteam/rt4` | A recorded contradiction and bond freeze precede forfeiture. |
| Run RT5 | `POST /v1/redteam/rt5` | The colluding accounts lose as much to demurrage as the idle control pair. |
| Run RT6 | `POST /v1/redteam/rt6` | Restricted uses and a signed receipt without a utilization event create no fee postings. |

Every browser form carries the session’s `_csrf` token. The control server first checks the sequencer hook log and refuses mutations when hooks are off. For a drill, it sends one empty POST to the same path on `WWAA_REDTEAM_URL` over the harness network. The server supplies bearer authentication from `WWAA_CONTROL_TOKEN` and a fresh idempotency key. It never retries a timed-out POST automatically.

The actor returns JSON containing `status` (`passed` or `failed`), `verdict`, `observed_outcome`, and the `reason_codes` array. It can also return `attack_id`, `rejecting_component`, `signer_calls_before`, `signer_calls_after`, `block_height`, `ran_at`, and `ledger_journal_ref`. The board uses the local catalog for expectations. Session counts reflect the last result on each card. They reset when the control process restarts.
