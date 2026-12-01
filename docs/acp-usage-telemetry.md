# Truthful ACP usage telemetry contract

## The contract (issue #102, revised by the estimated-usage channel)

`completion.usage` carries **only the adapter-local token estimate** in both
engines (Replay and Parked-MCP): a CJK-aware count of the text this adapter
itself pushed into, and received back from, the native session — built by the
single owner `parked/usage_contract.py::estimated_completion_usage`. **No
server-reported reading ever enters the channel.** Hermes Core treats
`completion.usage.prompt_tokens` as the authoritative single-request context
occupancy: `normalize_usage` reconstructs
`prompt_tokens = input + cache_read + cache_write`, the value seeds the usage
anchor (`agent/usage_anchor.py`), and the anchored figure is never deferred by
the preflight-compaction gate (`agent/turn_context.py::_preflight_request_tokens`).
The ACP `session/prompt` result `usage` is a per-turn **consumption sum** over
the server's internal model calls — `cachedReadTokens` accumulates each hop's
cached prefix — and is never a verified single-request occupancy reading. No
field on the current ACP surface is one, so none may seed the channel.

The estimate is honest about what it is: an adapter-observed lower bound at
transcript scale, deliberately missing the cache buckets (absence is honest; a
zero would be a claim). Because the adapter pushes the priced transcript
itself, its estimate anchors Core at the scale of the text actually sent —
never at the server's inflated hop-sum. The same reading flows through Core's
sanctioned accounting path (`record_response_usage` → session usage rows), so
downstream token statistics see ACP turns as ordinary measured rows instead of
a usage-less blind spot.

Provenance is machine-checkable, not just asserted: the builder stamps
`estimated=True` on the object it returns, and the live canary fails any judged
turn whose surfaced usage lacks the marker (`usage_provenance_unmarked`) — a
transformed or halved server sum can pass value-equality checks but never the
marker. The prompt side is one occupancy ledger shared with the rotation
checkpoint: a resumed turn charges the prior registry occupancy plus the
continuation delta exactly once, a fresh replay (including one whose later
correction attempt resumes) anchors on the full replay text, image blocks are
priced at Core's live per-image cost (`agent.image_token_cost`, not base64
text length) because a valid anchor makes Core skip its own image-aware rough
estimate, and the registry retains the FULL generated output (text, reasoning,
tool names and arguments), not just the surfaced answer. Two deliberate
divergences: the rotation checkpoint saturates at the native token limit while
the surfaced estimate does not (above the cap saturation forces the next
rotation and the anchor keeps the honest scale), and video blocks ride the
flat per-image price as a documented approximation.

Known interaction (accepted limitation): Core's `normalize_usage` reads only
the numeric buckets, so the `estimated` marker does NOT survive into Core's
accounting — `calibrate_from_usage` and the usage anchor see the estimate as
if it were a measured reading. Pricing images at the table's current value
makes the calibration residual usually self-confirming, but the adapter's
rendered transcript and Core's text-only delta are computed differently, so
plausible estimator noise can persist into the EMA (key-scoped to the
adapter's `(model, base_url)`). Closing this properly needs an upstream Core
contract: preserve estimate provenance through `normalize_usage` and skip
image-cost calibration for estimated rows while still anchoring context
occupancy. Until then this is an accepted limitation, not a claim of exactness
— and the alternative (no usage at all) is the #102 blind spot this revision
closes.

The rule is semantic, not numeric: no magnitude gate can make a consumption sum
safe as an occupancy anchor, and no gate is needed either — the estimate
builder has no access to wire readings. The decision is hardcoded in both
engines (`parked/client.py::_completion`, `client.py` prompt-result handling);
there is no eligibility flag, no configuration, and no compatibility layer. If
a future ACP surface ever exposes a verified occupancy source, admitting it is
a design change to `parked/usage_contract.py` first — never a local engine
fork.

### Revision history

- **issue #102 (v0.9.2):** pinned `completion.usage=None` to close the
  contamination channel (see the S1–S4 samples below). Side effect: Core took
  its usage-less path for every ACP turn — no usage anchor, no per-model usage
  rows, and downstream reports (e.g. `hermes-kanban-capacity`) had to read the
  adapter's own durable store to see ACP usage at all.
- **estimated-usage channel (this revision):** the channel carries the
  adapter-local estimate instead of `None`. Contamination stays structurally
  impossible (the builder cannot see server readings), compaction anchors stay
  at transcript scale, and plugin-to-plugin coupling disappears: usage reaches
  consumers exclusively through Core's accounting path.

### Why: the 2026-11-26 production samples (anonymized S1–S4)

The server's per-turn `cachedReadTokens` reached 861,529 against a ~57K durable
transcript (15x) and 6.03M against ~140K (43x). The cache bucket alone seeded
anchors up to 1.09M against a 1,048,576 window, firing premature compactions
while the real transcript was small. S4's shape defeats every magnitude gate:
`inputTokens≈0` passes growth gates and 861,529 passes any window cap — the
inflation mode moves the mass into the ungated field. This is why #6, #87 and
#99 (plausibility, 8x growth, window cap) each passed CI and still lost: they
policed a channel that must not exist.

## Retired machinery (issue #102 debt cleanup)

With the server-reported breakdown excluded from the usage channel, the
following were removed from both engines (not dormant — deleted; history lives
in git):

- the 8x growth-consistency gate and its tolerance constants (#87/#6);
- the first-turn plausibility gate (#87);
- the active-model context-window cap and its per-model limit tracking (#99);
- per-conversation `(reported, local)` baseline storage;
- the machine-wide consumption-semantics **verdict** store, `agentInfo`
  identity extraction, and `server_consumption_semantics` telemetry key (#6);
- the drop counters `dropped_semantics_unverified` and
  `dropped_inflated_turn_usage`;
- the prompt-result usage parser (`_turn_usage_from_prompt_result` /
  `_consumption_from_prompt_result`) — the breakdown is no longer parsed at all.

## What consumption telemetry still exists (and what it does NOT claim)

`usage_update` frames remain visible as explicitly-scoped, non-billing
telemetry. Nothing here is an invoice, a quota reading, or a context-occupancy
claim; the scope label is the static `unverified_server_semantics` for every
identity (the behavioral-verdict ladder that used to promote it is retired):

### Two different data classes — what is kept, what is lost

- **Prompt-result usage** (the `usage` object inside the `session/prompt`
  RESULT: `inputTokens`/`outputTokens`/`thoughtTokens`/`cachedReadTokens`/
  `totalTokens`) is DISCARDED by both engines: only `stopReason` is read from
  the result; the numeric breakdown is parsed nowhere, stored nowhere, and
  exported nowhere (the parked engine's former parser was deleted as dead
  code with #102). This is the cumulative-consumption class that poisoned
  Core's occupancy anchor (S1–S4); its loss is intentional and it must never
  be re-admitted into any path reaching `completion.usage`.
- **`usage_update` frames** (per-model-call `used`/`size` observations
  streamed as `session/update` notifications) are KEPT, per engine:
  - Replay: `context_occupancy` + `turn_consumption` on the completion's
    `antigravity_usage_telemetry` attribute, plus durable `usage_totals` in
    `cache/antigravity-acp-sessions.json` (below).
  - Parked-MCP: the completion's `antigravity_usage_observations` attribute
    (latest occupancy reading plus frame token fields), explicitly
    unverified, plus the same durable `usage_totals` (below) — since issue
    #124 the parked engine writes through the store the Replay engine uses,
    so switching engines no longer blinds per-session usage readers.
- **Core `/usage` and downstream token statistics**: `completion.usage`
  carries the adapter estimate, so Core's `record_response_usage` records
  per-model usage rows for ACP turns as ordinary measured rows
  (`billing_provider=antigravity-acp`). These are adapter-observed estimates,
  not billing: consumers that render them must mark them as estimates (the
  `hermes-kanban-capacity` report prints `(추정)` on bridge-provider rows) and
  must never read them as invoices or quota readings. Before this revision the
  rows were absent (usage-less path); before #102 they carried inflated sums
  (S2: 6.03M cache-read tokens on a ~140K-token transcript).

No new telemetry system was introduced: every kept field rides the
pre-existing attributes and state file above.

- `context_occupancy` in `antigravity_usage_telemetry`: the latest valid
  in-turn frame reading (`used`/`size`), `is_billing_usage: false`.
- `turn_consumption`: sum of valid nonzero frames observed inside the
  adapter's own in-flight `session/prompt` window, this turn.
- durable `usage_totals` in `cache/antigravity-acp-sessions.json`:
  per-Hermes-session sums keyed ONLY by the explicit Hermes session ID
  (never guessed; absent ID → no entry). Written by BOTH engines through the
  single owner `parked/usage_store.py` (issue #124); engine attribution is
  deliberately NOT split — one session's totals merge across engine
  switches. Schema `antigravity-acp-usage-totals-v1` with `summed_tokens`,
  `by_model`, `frames_observed`, timestamps, opaque native-session hash, and
  provenance `acp.usage_update.delta_sum(main-agent-only, may under-report,
  semantics unverified)`. `by_model` keys are the engine-recorded model
  string (the session's effective model id when known, otherwise the
  requested model or `antigravity-acp` — which may include a thinking-suffix
  composite id when selected), except the reserved `__unattributed__` bucket
  used when carrying forward legacy/pre-`by_model` mixed sums.

Accumulation is gated on structural lifecycle only, each rejection naming
itself in `usage_drop_counters`: whole-frame validity (`dropped_invalid`),
prompt-turn window (`dropped_outside_prompt_turn` — model-switch re-reports
and session-init placeholders land here), zero placeholders (`dropped_zero`),
missing identities (`dropped_no_session_identity`, `dropped_no_native_session`).
Frames are protocol-validated once in `parked/usage_contract.py`
(`usage_update_valid`, `nonnegative_usage_number`) — the single owner shared by
both engines; neither engine may re-bind these names (AST-enforced in
`tests/test_usage_contract_single_owner.py`). The durable store itself
(`parked/usage_store.py`: totals, counters, path, locks, atomic IO) is under
the same single-owner gate since issue #124; the Replay registry
(`conversation_state.py`) keeps its `add_usage_delta`/`note_usage_frame` API
only as delegation.

Window enforcement differs by engine shape (issue #124 decision): Replay
observes window-external frames in its handler and counts them as
`dropped_outside_prompt_turn`; the parked engine filters them at the session
boundary (`parked/session.py`'s `prompt_active` gate) BEFORE the durable
writer, so such frames neither sum nor count there. Neither engine may
accumulate a window-external re-report; the counter difference is diagnostic
only (pinned in `tests/design_c/test_c_usage_store.py`).

### Read contract (downstream consumers)

`usage_totals[<hermes_session_id>]` is fleet DIAGNOSTICS: observed server
processing for that Hermes session across BOTH engines and any engine switch.
`summed_tokens` is never billing, never context occupancy, and may under-report
(zero-delta frames are omitted; subagent calls excluded). `usage_drop_counters`
is additive fleet diagnostics, engine-merged. Entries are keyed by Hermes
session id only; the native ACP session appears solely as its opaque hash.

Per-turn token STATISTICS for consumers (e.g. the `hermes-kanban-capacity`
usage report) come from Core's accounting path — the estimated
`completion.usage` recorded as session usage rows — not from this store. No
consumer may read this adapter-private file; the only sanctioned boundary
between the adapter and any usage consumer is Hermes Core.

Known limits: the server omits zero-delta frames and excludes subagent calls,
so sums may under-report; there is no input/output split; failover-replayed
attempts' frames are not merged into the surfaced turn. When no valid frame is
observed the fields are `null` — a fabricated zero would suppress Core's
estimate, so it is never emitted.

Telemetry shape (all-null `request_usage` is the steady state, by contract):

```json
{
  "schema_id": "antigravity-acp-usage-v1",
  "status": "unavailable",
  "provider": "antigravity-acp",
  "model": "<requested model>",
  "request_usage": {
    "input_tokens": null, "output_tokens": null, "cache_read_tokens": null,
    "cache_write_tokens": null, "reasoning_tokens": null
  },
  "native_session_id_hash": "sha256:<opaque>",
  "turn_id_hash": "sha256:<opaque>",
  "context_occupancy": null,
  "turn_consumption": null
}
```

The native ACP session ID and per-turn correlation are SHA-256 opaque hashes
only. No prompt text, raw native IDs, credentials, or vendor payloads.

## Existing-anchor lifecycle (operational note)

A pre-#102 contaminated in-memory `agent._usage_anchor` is NOT cleared by a
missing usage reading, but under this revision every ACP turn supplies the
adapter estimate, and Core's `record_response_usage` re-anchors on every
usable reading — so the next recorded turn REPLACES a tainted anchor with the
honest estimate and the compression gate stops firing early. A restart is not
a reset: Core persists the anchor on the session row
(`model_config._usage_anchor`) and restores it into a resumed session whenever
the durable transcript still matches its fingerprint; the restored anchor
survives until the next recording replaces it. No silent database rewrite is
performed by this release. This is pinned by
`test_tainted_anchor_is_replaced_by_estimated_usage_recording` in the upstream
lane, which drives Core's real `record_response_usage` for both the poisoning
turn and the later estimated-usage turns.

## Validation strategy: CI vs live canary

CI PASS is not equivalent to "the production outage is solved"; the layers and
their honest limits are recorded here so nobody re-conflates them.

### CI (credential-free, every PR — no new workflows)

- Engine contract (both engines + stateless `llm_backend`):
  `tests/test_130_client_delta.py`, `tests/test_fake_acp_e2e.py` (incl. the
  S4-shaped e2e), `tests/design_c/test_c_usage_semantics.py`,
  `tests/design_c/test_c_usage_store.py` (issue #124 durable writer),
  `tests/test_llm_backend_policy_e2e.py`, `tests/test_121_client_stabilization.py`.
  These prove: on ANY server-reported shape (plausible, inflated, S4,
  malformed) the usage channel carries only the adapter estimate — never a
  server reading — consumption telemetry survives with the honest scope, and
  no gate state exists (`RETIRED_NAMES` removal pin in
  `tests/test_usage_contract_single_owner.py`).
- Core boundary (upstream-compatibility job, unmodified Hermes):
  `tests/test_upstream_hermes_runtime_contracts.py` — FULL-PATH regressions
  on the measured S1–S4 incident reports plus C1/C2 controls. RED feeds the
  pre-#102 completion shape through Core's real `record_response_usage`
  (normalize_usage → anchor → `_preflight_request_tokens` →
  `ContextCompressor.should_compress`): all four incidents poison the anchor
  and fire the compression gate against the true transcript. GREEN drives the
  SHIPPED Replay and Parked-MCP engines against the same reports: the anchor
  forms at adapter-observed (probe) scale only, never wire scale, and the gate
  never fires early. A lifecycle test pins that an existing tainted anchor is
  REPLACED by the next estimated-usage recording through the same real
  recording path.
- Red→Green evidence: the contract tests fail against `c52bc8e` (pre-fix)
  — verified in a throwaway worktree — and pass on this branch.

### Live credentialed canary (`scripts/acp_live_canary.py --parked-mcp`)

The canary is a SMOKE + semantic-regression lane against the real server, not
an endurance test:

- Smoke: connection, model selection, plain response, one parked MCP tool
  round with sentinel delivery, same-session follow-up, cancellation,
  direct-child teardown.
- Semantic regression (`usage_contract` verdict): for EVERY judged turn, the
  server's actual prompt-result usage is read off the wire and the engine's
  surfaced `completion.usage` is inspected against three independent signals.
  Any surfaced bucket equal to a server-reported figure →
  `surfaced_consumption_sum` FAIL (production breach shape, checked first).
  Missing usage channel → `usage_channel_missing` FAIL. Marker not strictly
  `estimated=True` → `usage_provenance_unmarked` FAIL. The marker is a stamp
  CONVENTION (a boolean any hand-built object could set), not proof by
  itself: the AST shape gate (only the contract module may construct
  usage-shaped objects in the plugin tree) and the floor below are BOUNDED
  checks, not proof — they catch the historical breach shape and any
  under-pricing of the observed transcript, but a deliberately forged value
  that is marked, non-colliding, and above the transcript floor would pass.
  Non-numeric or negative totals → `surfaced_total_not_numeric`
  FAIL (fail closed). Surfaced total below the transcript the canary
  independently estimated for that turn → `estimate_below_observed_transcript`
  FAIL (a marked but arbitrary value cannot price less than the text it must
  have covered). All signals clean → `estimated_usage` PASS. Server never
  reported usage → the contamination channel was not exercised
  (`estimated_no_server_report`), noted in the summary.
- NOT covered by the canary (CI-only or unverified): long multi-hour
  endurance, real Core-side compaction decisions in the canary process, and
  anchor lifecycle across restarts. Treat those as NOT RUN unless separately
  executed. The judged-turn set is the final tool-round completion plus the
  follow-up turn (paired by prompt id when the server reports ids); earlier
  tool rounds of the same request are not individually judged in CI — the
  AST shape gate and the ledger unit tests cover their construction.

## Downstream ownership

This repository owns only the provider-boundary attribute and the fake-ACP
contract tests. It does not change or deploy Hermes Core, installed PAR
files, user profiles, databases, or running services.

- Hermes Core owns extraction and persistence of the response-level
  metadata. It must preserve provider/model identity and an explicit
  unavailable status rather than normalize missing request usage to numeric
  zero, and it owns how its own usage recording, session rows, and reporting
  surfaces interpret a provider that reports no billing usage.
- The adapter supplies provider/model plus opaque ACP session/turn
  correlations. Downstream attribution (profiles, tasks, runs, worker
  sessions) comes from the caller's execution context; those IDs are not
  inferable from ACP's prompt protocol and must not be fabricated here.

Downstream consumers that need persistence or reporting regressions for the
"provider reports no billing usage" case must add executable tests in their
own repositories; this repository pins only the provider-side boundary.

## Credential-free quick run

```sh
python -m pytest -q \
  tests/test_130_client_delta.py \
  tests/test_fake_acp_e2e.py \
  tests/test_121_client_stabilization.py \
  tests/test_usage_telemetry_contract.py \
  tests/test_usage_contract_single_owner.py
```

The upstream-boundary file runs only in the upstream-compatibility job
against an installed official Hermes checkout.
