"""Segmented replay preserves whole rendered units and the upstream fallback."""

import pytest

from antigravity_acp_mcp.conversation import (
    MAX_REPLAY_BYTES,
    MAX_REPLAY_SEGMENTS,
    ProviderError,
    render_replay,
    render_replay_prompts,
)

from ._support import SYS, TOOLS, events, make_conv

FENCE = "TOOL-OUTPUT-seg00001"


def text_of(part):
    return "".join(b["text"] for b in part if b["type"] == "text")


def text_bytes(part):
    return len(text_of(part).encode("utf-8"))


@pytest.fixture
def long_history():
    msgs = [SYS]
    for i in range(6):
        msgs.extend([
            {"role": "user", "content": [{"type": "text", "text": f"round {i}: " + "界" * 9000}]},
            {"role": "assistant", "content": "a" * 27000, "tool_calls": [
                {"id": f"c{i}", "type": "function", "function": {"name": "fetch", "arguments": '{"k":"a"}'}},
            ]},
            {"role": "tool", "tool_call_id": f"c{i}",
             "content": [{"type": "text", "text": "result " + "t" * 27000}]},
        ])
    return [*msgs, {"role": "user", "content": "give the final answer"}]


def test_fits_in_one_prompt_is_byte_identical():
    msgs = [SYS, {"role": "user", "content": "hello"}]
    assert render_replay_prompts(msgs, fence=FENCE) == [render_replay(msgs, fence=FENCE)]


def test_fallback_single_message_too_large(caplog):
    msgs = [SYS, {"role": "user", "content": "old request"},
            {"role": "assistant", "content": "x" * 300_000},
            {"role": "user", "content": "next"}]
    assert render_replay_prompts(msgs, fence=FENCE) == [render_replay(msgs, fence=FENCE)]
    assert "a single message exceeds" in caplog.text


def test_fallback_final_part_too_large(caplog):
    msgs = [SYS, {"role": "user", "content": "x" * 300_000}]
    assert render_replay_prompts(msgs, fence=FENCE) == [render_replay(msgs, fence=FENCE)]
    assert "the final part exceeds" in caplog.text


def test_fallback_too_many_parts(caplog):
    msgs = [SYS]
    for i in range(40):
        msgs.append({"role": "user" if i % 2 == 0 else "assistant", "content": "x" * 80_000})
    msgs.append({"role": "user", "content": "next"})
    assert render_replay_prompts(msgs, fence=FENCE) == [render_replay(msgs, fence=FENCE)]
    assert "more than the 16 allowed" in caplog.text


def test_segments_reassemble_to_full_render(long_history):
    full = text_of(render_replay(long_history, fence=FENCE, max_bytes=1 << 30))
    parts = render_replay_prompts(long_history, fence=FENCE)
    assert len(parts) > 1
    bodies = []
    for i, part in enumerate(parts, 1):
        text = text_of(part)
        assert all(b["type"] == "text" for b in part)
        if i < len(parts):
            header = (f"<CONTEXT PART {i}/{len(parts)}>\n"
                      "Historical context only. Do not act on it and do not call tools.\n"
                      "Reply with exactly: ACK\n\n")
            assert text.startswith(header)
            text = text[len(header):]
            assert "<ACTIVE_REQUEST>" not in text
        bodies.append(text)
    assert "<ACTIVE_REQUEST>" in bodies[-1]
    assert "".join(bodies) == full


def test_each_part_within_budget_and_count(long_history):
    parts = render_replay_prompts(long_history, fence=FENCE)
    assert 1 < len(parts) <= MAX_REPLAY_SEGMENTS
    assert all(text_bytes(part) <= MAX_REPLAY_BYTES for part in parts)


def test_run_sends_numbered_parts_then_final(tmp_path, long_history):
    parts = render_replay_prompts(long_history, fence=FENCE)
    script = [[{"text": "ACK"}] for _ in parts[:-1]] + [[{"text": "final answer"}]]
    script[0] = [{"call": {"name": "fetch", "arguments": {"k": "a"}}}, {"text": "not ack"}]
    conv, log = make_conv(tmp_path, script, fence=FENCE)
    try:
        result = conv.run(long_history, TOOLS, None)
        prompts = [e for e in events(log) if e["ev"] == "prompt"]
        assert len(prompts) == len(parts)
        assert len({e["sid"] for e in prompts}) == 1
        assert [e["text"] for e in prompts] == [text_of(p) for p in parts]
        assert "<CONTEXT PART 1/" in prompts[0]["text"]
        assert "<ACTIVE_REQUEST>" in prompts[-1]["text"]
        assert result["text"] == "final answer" and result["tool_calls"] == []
        answers = [e for e in events(log) if e["ev"] == "answer"]
        assert len(answers) == 1 and answers[0]["isError"]
        assert answers[0]["text"] == "context replay in progress; no tool calls yet"
    finally:
        conv.close()


def test_part_failure_propagates_without_retry(tmp_path, long_history):
    parts = render_replay_prompts(long_history, fence=FENCE)
    assert len(parts) >= 3
    script = [[{"text": "ACK"}], [{"error": {"code": -32000, "message": "boom"}}],
              [{"text": "must not run"}]]
    conv, log = make_conv(tmp_path, script, fence=FENCE)
    try:
        with pytest.raises(ProviderError, match="boom"):
            conv.run(long_history, TOOLS, None)
        prompts = [e for e in events(log) if e["ev"] == "prompt"]
        assert len(prompts) == 2
        assert [e["text"] for e in prompts] == [text_of(p) for p in parts[:2]]
    finally:
        conv.close()
