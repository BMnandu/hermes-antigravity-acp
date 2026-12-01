"""Single owner of the ACP usage contract for BOTH engines.

The Replay engine (the parent package's flat modules) and the Parked-MCP
engine (this subpackage) must treat server-reported usage with IDENTICAL
rules.  The contract is:

1. ``completion.usage`` carries ONLY an adapter-local token ESTIMATE built by
   :func:`estimated_completion_usage` — a CJK-aware count of the text this
   adapter actually sent into the native session and received back from it.
   It is labelled an estimate at every surface that consumes it; it is never
   presented as a provider-measured reading.  Hermes Core treats
   ``completion.usage.prompt_tokens`` as the single-request context occupancy
   anchor (agent/usage_anchor.py, agent/turn_context_compaction.py), and the
   adapter is the only party that sees the exact serialized prompt the native
   session holds, so its estimate is the honest anchor — strictly better than
   Core's chars//4 fallback, which under-counts CJK transcripts ~4x.
   The issue #102 invariant survives in full force for SERVER-REPORTED data:
   the ACP ``session/prompt`` result ``usage`` is a per-turn CONSUMPTION sum
   over the server's internal model calls — ``cachedReadTokens`` accumulates
   each internal hop's cached prefix and can exceed the durable transcript by
   an order of magnitude (2026-11-26 samples: 861,529 cache-read against a
   ~57K transcript; 6.03M against ~140K) — and NO server-reported reading may
   ever appear in ``completion.usage``.  Only values derived from text this
   adapter itself observed are eligible.
2. ``usage_update`` frames are protocol-validated here (whole-frame validity)
   and captured ONLY as explicitly-scoped, ``is_billing_usage: False``
   provider telemetry (observations, turn sums, durable deltas).

Issue #102 also retired the magnitude-gate machinery that the old contract
hung off ``completion.usage`` — the 8x growth gate (#87/#6), the first-turn
plausibility gate (#87), the context-window cap (#99), their per-conversation
baselines and per-model limit tracking, and the consumption-semantics verdict
store they were the sole writers of.  Those gates policed a value that must
now never reach Core at all; keeping them would defend a channel the contract
already pins shut.  Drift history lives in git and docs/acp-usage-telemetry.md;
neither engine may reimplement those decisions locally.

Location note: this lives in ``parked/`` because the design_c test lane
bootstraps this subpackage standalone (as ``antigravity_acp_mcp``) and must
not import from the parent package; the Replay engine imports it as
``.parked.usage_contract``.  It is shared contract, not parked-private
policy.
"""

from __future__ import annotations

import math
from types import SimpleNamespace
from typing import Any


def nonnegative_usage_number(value: Any) -> bool:
    """Validate one numeric field inside an ACP ``usage_update`` frame."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    return isinstance(value, float) and math.isfinite(value) and value >= 0


def usage_update_valid(update: Any) -> bool:
    """Whole-frame validity for ``usage_update`` ``used``/``size`` fields.

    A frame carrying any present-but-invalid ``used`` or ``size`` value is
    rejected as a whole so corrupt frames never contribute a sibling field to
    ANY telemetry consumer.  Partial frames carrying only one valid field
    remain valid.
    """
    if (
        not isinstance(update, dict)
        or str(update.get("sessionUpdate") or "").strip() != "usage_update"
    ):
        return False
    present = [field for field in ("used", "size") if field in update]
    return bool(present) and all(
        nonnegative_usage_number(update[field]) for field in present
    )


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (CJK ~1 token/char, other ~1 token/3 chars).

    Explicit loop with an early break: this runs on every prompt build in both
    engines' hot paths, and the generator/`any()` form measured ~2.6-2.9x
    slower on long transcripts (external review of PR #89, timeit on 330K
    chars).  Outputs are identical; do not "simplify" back to a comprehension.
    """
    if not text:
        return 0
    cjk = 0
    for ch in text:
        code = ord(ch)
        for lo, hi in _CJK_RANGES:
            if lo <= code <= hi:
                cjk += 1
                break
    return cjk + (len(text) - cjk) // 3 + 1


def transcript_tokens(messages: list[dict[str, Any]]) -> int:
    """Local estimate of the transcript this adapter grew.

    Used for prompt-sizing bookkeeping (``ACPConversationState.native_tokens``
    resume deltas) and as the informational ``local_estimate_tokens`` reading
    in the live canary report — where the canary floor check additionally
    uses it as an INDEPENDENT yardstick: a surfaced estimate below the
    transcript the canary itself observed cannot have priced that transcript.
    (The magnitude gates that consumed it were retired with issue #102.)
    """
    total = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total += estimate_tokens(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    total += estimate_tokens(part["text"])
        for call in msg.get("tool_calls") or []:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict):
                total += estimate_tokens(str(fn.get("name") or "")) + estimate_tokens(
                    str(fn.get("arguments") or "")
                )
    return total


def estimated_completion_usage(prompt_tokens: int, completion_tokens: int,
                               reasoning_tokens: int = 0) -> SimpleNamespace:
    """Build the one ``completion.usage`` object shape both engines may return.

    Every field is an adapter-local :func:`estimate_tokens` reading over text
    this adapter itself sent or received — never a server-reported value
    (module contract rule 1).  ``prompt_tokens`` is the adapter's estimate of
    the full context the native session holds for this request;
    ``completion_tokens`` is this turn's generated output (its
    ``reasoning_tokens`` subset reported separately, OpenAI shape).  Cache
    buckets stay absent: the adapter observes no cache accounting, and an
    absent bucket is honest where a zero would be a claim.  ``estimated=True``
    marks the provenance for any consumer that can check it; consumers that
    cannot must treat these rows as estimates, not billing (docs).
    """
    prompt = max(0, int(prompt_tokens))
    completion = max(0, int(completion_tokens))
    reasoning = min(max(0, int(reasoning_tokens)), completion)
    usage = SimpleNamespace(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=prompt + completion,
        estimated=True,
    )
    if reasoning:
        usage.completion_tokens_details = SimpleNamespace(reasoning_tokens=reasoning)
    return usage


# Hermes Core's flat per-image price for rough estimates when nothing has been
# learned for the model@host (agent/image_token_cost.DEFAULT_IMAGE_TOKEN_COST).
_DEFAULT_IMAGE_TOKEN_COST = 1500


def image_estimate_tokens(count: int) -> int:
    """Price image/video blocks for the occupancy estimate.

    Text estimators cannot see image payloads, and Hermes Core treats a valid
    ``prompt_tokens`` anchor as authoritative — bypassing its own rough
    estimate that does price images.  Under-counting images would therefore
    suppress needed compaction and poison Core's image-cost calibration with
    the residual.  Price each block at Core's CURRENT per-image cost (the
    learned value bound for the running turn, else the flat default) so the
    adapter estimate and Core's rough estimate stay mutually consistent.
    """
    if count <= 0:
        return 0
    try:
        from agent.image_token_cost import current_image_token_cost

        cost = int(current_image_token_cost())
    except Exception:  # noqa: BLE001 - standalone/test contexts have no Core
        cost = _DEFAULT_IMAGE_TOKEN_COST
    return count * max(0, cost)


_CJK_RANGES = (
    (0x1100, 0x11FF), (0x2E80, 0x2FFF), (0x3040, 0x30FF), (0x3130, 0x318F),
    (0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xAC00, 0xD7AF), (0xF900, 0xFAFF),
    (0xFE30, 0xFE4F), (0xFF00, 0xFFDC), (0x20000, 0x3134F),
)
