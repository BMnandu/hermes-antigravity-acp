"""Usage semantics (shared contract; Parked-MCP engine).

The contract (docs/acp-usage-telemetry.md): ``completion.usage`` carries ONLY
the adapter-local CJK-aware token estimate built by
``usage_contract.estimated_completion_usage`` — text this adapter itself sent
and received.  SERVER-REPORTED readings may never enter it: the
``session/prompt`` result breakdown is a per-turn CONSUMPTION sum over the
server's internal model calls, and Hermes Core anchors its compaction
decisions on ``completion.usage.prompt_tokens``.  ``usage_update`` frames stay
visible as explicitly-scoped, non-billing observations.  The magnitude gates
that used to police the contaminated channel (first-turn plausibility, 8x
growth, window cap) are retired with the channel itself.

Replays: the #194 chain audit (25.39M "tokens" that were a frame integral),
the 2026-11-23 incident (~31K transcript reported as ~1.07M), and the 2026-11-26
S4 sample (861,529 cachedReadTokens against a ~57K transcript that slipped
through the window cap because it only checked ``inputTokens``).
"""

from ._support import SYS, TOOLS, make_conv


def _run_turn(conv, messages, reply):
    messages.append({"role": "assistant", "content": reply})
    return messages


def test_builder_stamps_the_estimate_provenance_marker(tmp_path):
    """Canary provenance signal: only the contract builder stamps
    ``estimated=True``.  A surfaced usage without the marker did not come
    from the contract, whatever its values say."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimated_completion_usage
    u = estimated_completion_usage(100, 30, 10)
    assert u.estimated is True
    conv, _ = make_conv(tmp_path, [[{"text": "hi"}]])
    try:
        r = conv.run([SYS, {"role": "user", "content": "q"}], TOOLS, "m")
        assert _completion(r, "m").usage.estimated is True
    finally:
        conv.close()


def test_image_estimate_prices_blocks_at_core_image_cost(monkeypatch):
    """The per-image price comes from Core's live table (learned cost), not
    a frozen constant; zero blocks are free; blocks scale linearly."""
    import sys as _sys
    import types as _types

    from antigravity_acp_mcp import usage_contract as uc

    if "agent" not in _sys.modules:
        agent_pkg = _types.ModuleType("agent")
        agent_pkg.__path__ = []  # type: ignore[attr-defined]
        monkeypatch.setitem(_sys.modules, "agent", agent_pkg)
    stub = _types.ModuleType("agent.image_token_cost")
    stub.current_image_token_cost = lambda: 777  # type: ignore[attr-defined]
    monkeypatch.setitem(_sys.modules, "agent.image_token_cost", stub)
    assert uc.image_estimate_tokens(0) == 0
    assert uc.image_estimate_tokens(2) == 1554


def test_image_blocks_are_priced_into_the_sent_estimate(tmp_path):
    """Core treats a valid prompt_tokens anchor as authoritative and skips its
    own image-aware rough estimate — so image blocks must be priced at Core's
    per-image cost.  Counting them as base64 text (or not at all) suppresses
    the compaction signal for multimodal prefixes."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens, image_estimate_tokens
    conv, _ = make_conv(tmp_path, [[{"text": "ok"}]])
    try:
        r = conv.run(
            [SYS, {"role": "user", "content": [
                {"type": "text", "text": "describe"},
                {"type": "image_url",
                 "image_url": {"url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}},
            ]}],
            TOOLS, "m")
        u = _completion(r, "m").usage
        assert u.prompt_tokens >= estimate_tokens("describe") + image_estimate_tokens(1)
    finally:
        conv.close()


def test_prompt_result_usage_never_surfaces_as_completion_usage(tmp_path):
    """Even a complete, plausible breakdown may not seed Core's anchor; the
    channel carries only the adapter's own text estimate."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens
    conv, _ = make_conv(tmp_path, [[{"result_usage": {"inputTokens": 900, "outputTokens": 40,
                                                      "thoughtTokens": 10, "totalTokens": 950,
                                                      "cachedReadTokens": 100}},
                                   {"text": "hi"}]])
    try:
        r = conv.run([SYS, {"role": "user", "content": "q"}], TOOLS, "m")
        u = _completion(r, "m").usage
        assert u is not None
        assert u.completion_tokens == estimate_tokens("hi")
        assert u.prompt_tokens not in {900, 950, 100, 40, 10}
        assert u.total_tokens == u.prompt_tokens + u.completion_tokens
    finally:
        conv.close()


def test_s4_shaped_breakdown_never_surfaces(tmp_path):
    """2026-11-26 S4 replay: the hop-sum cache-read (861,529) that the #99
    window cap passed verbatim (it only checked inputTokens=0) must not reach
    Core — the estimate channel carries only adapter-observed text."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens
    conv, _ = make_conv(tmp_path, [[
        {"usage": {"used": 45_000, "size": 1_048_576}},
        {"result_usage": {"inputTokens": 0, "outputTokens": 306, "thoughtTokens": 17_000,
                          "totalTokens": 878_835, "cachedReadTokens": 861_529}},
        {"text": "hi"}]])
    try:
        r = conv.run([SYS, {"role": "user", "content": "q"}], TOOLS, "m")
        c = _completion(r, "m")
        u = c.usage
        assert u is not None
        assert u.completion_tokens == estimate_tokens("hi")
        assert u.prompt_tokens not in {45_000, 878_835, 861_529, 1_048_576, 17_000, 306}
        assert u.total_tokens < 10_000  # estimate scale, never a hop-sum
        # The server's own observation survives only as scoped telemetry.
        assert c.antigravity_usage_observations["used"] == 45_000
        assert c.antigravity_usage_observations["is_billing_usage"] is False
    finally:
        conv.close()


def test_occupancy_only_prompt_keeps_frames_out_of_usage(tmp_path):
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens
    conv, _ = make_conv(tmp_path, [[{"usage": {"used": 1200, "size": 1000000}}, {"text": "hi"}]])
    try:
        r = conv.run([SYS, {"role": "user", "content": "q"}], TOOLS, "m")
        c = _completion(r, "m")
        # the #194 class: frame `used` must never surface as prompt_tokens
        assert c.usage is not None
        assert c.usage.prompt_tokens != 1200
        assert c.usage.completion_tokens == estimate_tokens("hi")
        assert c.antigravity_usage_observations["used"] == 1200
        assert c.antigravity_usage_observations["is_billing_usage"] is False
    finally:
        conv.close()


def test_inflated_growth_shapes_never_surface_on_any_turn(tmp_path):
    """2026-11-23 incident replay (Parked-MCP): neither the plausible first
    turn nor the ~50x inflated second turn may seed usage; the estimate stays
    at adapter-observed scale and grows only with real sent context."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens
    conv, _ = make_conv(tmp_path, [
        [{"result_usage": {"inputTokens": 10_000, "outputTokens": 5, "totalTokens": 10_005}}, {"text": "one"}],
        [{"result_usage": {"inputTokens": 509_000, "outputTokens": 5, "totalTokens": 509_005}}, {"text": "two"}],
    ])
    msgs = [SYS, {"role": "user", "content": "q1"}]
    try:
        r1 = conv.run(msgs, TOOLS, "m")
        u1 = _completion(r1, "m").usage
        assert u1.completion_tokens == estimate_tokens("one")
        assert u1.prompt_tokens not in {10_000, 10_005}
        msgs = _run_turn(conv, msgs, "one")
        msgs.append({"role": "user", "content": "q2"})
        r2 = conv.run(msgs, TOOLS, "m")
        u2 = _completion(r2, "m").usage
        assert u2.completion_tokens == estimate_tokens("two")
        assert u2.prompt_tokens not in {509_000, 509_005}
        assert u2.total_tokens < 10_000
        # The estimate tracks real adapter-observed growth: turn 2's prompt
        # includes turn 1's sent text and the server's reply.
        assert u2.prompt_tokens > u1.prompt_tokens
    finally:
        conv.close()


def test_estimate_is_cjk_aware(tmp_path):
    """A Korean reply estimates at ~1 token/char — the whole point of the
    adapter-side estimator over Core's chars//4 fallback."""
    from antigravity_acp_mcp.client import _completion
    from antigravity_acp_mcp.usage_contract import estimate_tokens
    korean = "안녕하세요 시스템 정상 동작 확인을 완료했습니다"
    conv, _ = make_conv(tmp_path, [[{"text": korean}]])
    try:
        r = conv.run([SYS, {"role": "user", "content": "q"}], TOOLS, "m")
        u = _completion(r, "m").usage
        assert u.completion_tokens == estimate_tokens(korean)
        assert u.completion_tokens >= len(korean) // 2
    finally:
        conv.close()


def test_transcript_estimate_counts_text_and_tool_calls():
    from antigravity_acp_mcp.usage_contract import transcript_tokens
    empty = transcript_tokens([])
    grown = transcript_tokens([
        {"role": "user", "content": "x" * 300},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "1", "type": "function", "function": {"name": "some_tool", "arguments": '{"a": 1}'}}]},
    ])
    assert grown - empty > 100
