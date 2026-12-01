"""Issue #124: the Parked-MCP engine persists per-session usage totals.

The durable writer is the shared single owner ``parked/usage_store.py`` — both
engines write ONE schema, so an engine switch no longer blinds per-session
readers (e.g. the hermes-kanban-capacity report). These tests drive the REAL
parked Conversation against the fake agy and read the store file back.

The lane conftest pins ``HERMES_ANTIGRAVITY_ACP_STATE_FILE`` into tmp_path, so
these never touch a real Hermes home. Session identity is injected at the seam
boundary (``conversation.get_runtime_session_env``) to stay deterministic
regardless of the lane's gateway availability; the seam's own env/ContextVar
fallback is pinned by the compat tests.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import types
from pathlib import Path

from antigravity_acp_mcp.acp_connection import AcpConnection
from antigravity_acp_mcp.conversation import Conversation

from ._support import FAKE_AGY, TOOLS

_CAPTURE = "antigravity_acp_mcp.conversation.get_runtime_session_env"


def _payload() -> dict:
    path = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    if not path.exists():  # no frame ever reached the store: nothing was written
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _make(tmp_path: Path, behaviour: dict) -> Conversation:
    # The fake indexes its script by the count of prompt events in this log;
    # without a log path every prompt would replay script[0].
    tmp_path.mkdir(parents=True, exist_ok=True)
    blob = json.dumps({**behaviour, "log": str(tmp_path / "agy.log")})

    def spawn(key: str, cwd: str) -> AcpConnection:
        conn = AcpConnection(sys.executable, [FAKE_AGY, blob], cwd)
        conn.start()
        conn.initialize()
        return conn

    return Conversation("k1", spawn)


def test_parked_turn_persists_usage_totals(tmp_path, monkeypatch):
    """In-window frames accumulate into the schema-v1 entry keyed by the
    explicit Hermes session id — the exact shape the Replay engine writes."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-c-session", "key-must-not-appear"))
    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 500, "size": 1_048_576}},
        {"usage": {"used": 250, "size": 1_048_576}},
        {"text": "ok"},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "ok"
    finally:
        conv.close()

    payload = _payload()
    entry = payload["usage_totals"]["hermes-c-session"]
    assert entry["schema"] == "antigravity-acp-usage-totals-v1"
    assert entry["summed_tokens"] == 750
    assert entry["frames_observed"] == 2
    assert entry["by_model"] == {"m": 750}
    assert entry["semantics"] == "unverified_server_semantics"
    assert entry["native_session_id_hash"].startswith("sha256:")
    assert payload["usage_drop_counters"]["frames_seen"] == 2
    assert "key-must-not-appear" not in json.dumps(payload)


def test_corrupt_non_utf8_checkpoint_never_breaks_completion(tmp_path, monkeypatch):
    """Adversarial-review P2: a checkpoint holding undecodable bytes is
    optional telemetry.  UnicodeDecodeError is a ValueError, not an OSError,
    so it escaped the read boundary and aborted Conversation.run.  Recovery:
    treat the corrupt file as empty; the next atomic write replaces it."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-corrupt-checkpoint", ""))
    state_file = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_bytes(b"\xff\xfe\x00not-utf8")

    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 123, "size": 1_048_576}},
        {"text": "should-complete"},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "should-complete"
    finally:
        conv.close()

    payload = _payload()
    entry = payload["usage_totals"]["hermes-corrupt-checkpoint"]
    assert entry["summed_tokens"] == 123
    assert entry["frames_observed"] == 1
    assert payload["usage_drop_counters"]["frames_seen"] == 1


def test_huge_int_literal_checkpoint_never_breaks_completion(tmp_path, monkeypatch):
    """Adversarial-review P2-1: CPython's >4300-digit int literal limit raises
    a plain ValueError from json.loads — NOT a JSONDecodeError — and escaped
    the read boundary, aborting the completion. Recovery: treat as empty."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-huge-int-store", ""))
    state_file = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_bytes(b'{"version":1,"states":{},"x":' + b"9" * 5000 + b"}")

    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 77, "size": 1_048_576}},
        {"text": "huge-int-ok"},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "huge-int-ok"
    finally:
        conv.close()

    entry = _payload()["usage_totals"]["hermes-huge-int-store"]
    assert entry["summed_tokens"] == 77


def test_lone_surrogate_checkpoint_never_breaks_tool_handout(tmp_path, monkeypatch):
    """Adversarial-review P2-2a: valid ASCII JSON that decodes to a lone
    surrogate made the ensure_ascii=False dump raise UnicodeEncodeError
    mid-write, aborting the tool handout. The store now serializes pure ASCII
    and the unrelated corrupt entry survives untouched."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-surrogate-store", ""))
    state_file = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_bytes(
        b'{"version":1,"states":{},"usage_totals":{"unrelated":{"model":"\\ud800"}}}'
    )

    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 60, "size": 1_048_576}},
        {"call": {"name": "fetch", "arguments": {"k": "1"}}},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert len(result["tool_calls"]) == 1
    finally:
        conv.close()

    payload = _payload()
    assert payload["usage_totals"]["hermes-surrogate-store"]["summed_tokens"] == 60
    assert payload["usage_totals"]["unrelated"]["model"] == "\ud800"


def test_oversized_counter_write_is_telemetry_loss_not_completion_failure(
    tmp_path, monkeypatch
):
    """Adversarial-review P2-2b: incrementing a stored 4300-digit counter
    crosses CPython's int->str limit and the dump raises ValueError. The write
    is skipped non-fatally (corrupt evidence preserved); the completion
    returns."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-oversized-counter", ""))
    state_file = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_bytes(
        b'{"version":1,"states":{},"usage_drop_counters":{"frames_seen":'
        + b"9" * 4300 + b"}}",
    )

    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 42, "size": 1_048_576}},
        {"text": "counter-ok"},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "counter-ok"
    finally:
        conv.close()

    # The failed counter write never replaced the file with a truncated
    # store: the oversized counter survives verbatim and the totals write
    # (a separate critical section) still landed.
    payload = _payload()
    assert payload["usage_drop_counters"]["frames_seen"] == 10 ** 4300 - 1
    assert payload["usage_totals"]["hermes-oversized-counter"]["summed_tokens"] == 42


def test_absurd_stored_total_meeting_float_delta_never_breaks_completion(
    tmp_path, monkeypatch
):
    """Adversarial-review P2-3: a stored 10**400 int total plus a 0.5 float
    delta raises OverflowError during accumulation. Isolated as telemetry
    loss — no magnitude gate is added to legitimate frames."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-absurd-total", ""))
    state_file = Path(os.environ["HERMES_ANTIGRAVITY_ACP_STATE_FILE"])
    state_file.parent.mkdir(parents=True, exist_ok=True)
    huge = 10 ** 400
    state_file.write_text(json.dumps({
        "version": 1,
        "states": {},
        "usage_totals": {
            "hermes-absurd-total": {
                "schema": "antigravity-acp-usage-totals-v1",
                "hermes_session_id": "hermes-absurd-total",
                "model": "m",
                "summed_tokens": huge,
                "by_model": {"m": huge},
                "frames_observed": 1,
                "first_seen": 1,
                "last_seen": 1,
                "native_session_id_hash": "sha256:old",
                "provenance": "x",
                "semantics": "unverified_server_semantics",
            },
        },
    }), encoding="utf-8")

    conv = _make(tmp_path, {"script": [[
        {"usage": {"used": 0.5, "size": 1_048_576}},
        {"text": "absurd-ok"},
    ]]})
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "absurd-ok"
    finally:
        conv.close()

    # The failed accumulation write was skipped: stored total untouched.
    entry = _payload()["usage_totals"]["hermes-absurd-total"]
    assert entry["summed_tokens"] == huge


def test_turns_accumulate_into_one_entry(tmp_path, monkeypatch):
    """A second turn on the same conversation adds to the SAME entry."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-c-two-turns", ""))
    conv = _make(tmp_path, {"script": [
        [{"usage": {"used": 100, "size": 1_048_576}}, {"text": "one"}],
        [{"usage": {"used": 40, "size": 1_048_576}}, {"text": "two"}],
    ]})
    msgs = [{"role": "user", "content": "q1"}]
    try:
        r1 = conv.run(msgs, TOOLS, "m")
        msgs = [*msgs, {"role": "assistant", "content": r1["text"]},
                {"role": "user", "content": "q2"}]
        conv.run(msgs, TOOLS, "m")
    finally:
        conv.close()

    entry = _payload()["usage_totals"]["hermes-c-two-turns"]
    assert entry["summed_tokens"] == 140
    assert entry["frames_observed"] == 2


def test_window_external_frames_never_reach_the_store(tmp_path, monkeypatch):
    """Parked filters window-external frames at the session boundary
    (session.py's prompt_active gate) BEFORE the durable writer: both
    pre-prompt placeholders and post-response re-reports neither sum nor count.
    Replay counts the same frames as dropped_outside_prompt_turn; the
    divergence is diagnostic-only and pinned here so neither engine may
    silently start accumulating re-reports (issue #124 decision)."""
    monkeypatch.setattr(_CAPTURE, lambda: ("hermes-c-window", ""))
    conv = _make(tmp_path, {
        "script": [[{"text": "ok"}, {"post_prompt_usage": {"used": 8888, "size": 1}}]],
        "pre_prompt_usage": {"used": 9999, "size": 1},
    })
    try:
        result = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
        assert result["text"] == "ok"
    finally:
        conv.close()

    payload = _payload()
    assert "hermes-c-window" not in payload.get("usage_totals", {})
    assert payload.get("usage_drop_counters", {}).get("frames_seen", 0) == 0


def test_missing_session_identity_fails_closed(tmp_path, monkeypatch):
    """A seam lookup failure must NOT inherit a previous id: the frame is
    counted as dropped_no_session_identity and no totals entry is created."""

    def boom():
        raise RuntimeError("ambiguous delegated child")

    monkeypatch.setattr(_CAPTURE, boom)
    conv = _make(tmp_path, {"script": [[{"usage": {"used": 300, "size": 1}}, {"text": "ok"}]]})
    try:
        conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
    finally:
        conv.close()

    payload = _payload()
    assert not payload.get("usage_totals")
    counters = payload["usage_drop_counters"]
    assert counters["frames_seen"] == 1
    assert counters["dropped_no_session_identity"] == 1


def test_rebinding_across_held_tool_and_continue(tmp_path, monkeypatch):
    """Each begin() rebinds the active Hermes session ID on the SAME
    Conversation across resume_held and continue."""
    current = {"sid": "hermes-c-s1"}
    monkeypatch.setattr(_CAPTURE, lambda: (current["sid"], ""))
    conv = _make(tmp_path, {"script": [
        [
            {"usage": {"used": 10, "size": 1_048_576}},
            {"call": {"name": "fetch", "arguments": {"k": "1"}}},
            {"usage": {"used": 20, "size": 1_048_576}},
            {"text": "step2"},
        ],
        [
            {"usage": {"used": 30, "size": 1_048_576}},
            {"text": "step3"},
        ],
    ]})
    msgs: list[dict] = [{"role": "user", "content": "q1"}]
    try:
        r1 = conv.run(msgs, TOOLS, "m")
        assert len(r1["tool_calls"]) == 1
        call = r1["tool_calls"][0]
        current["sid"] = "hermes-c-s2"
        msgs = [
            *msgs,
            {"role": "assistant", "content": r1["text"], "tool_calls": [
                {"id": call.id, "type": "function", "function": {"name": call.name, "arguments": "{}"}}
            ]},
            {"role": "tool", "tool_call_id": call.id, "content": "ok"},
        ]
        r2 = conv.run(msgs, TOOLS, "m")
        assert r2["text"] == "step2"
        current["sid"] = "hermes-c-s3"
        msgs = [*msgs, {"role": "assistant", "content": r2["text"]}, {"role": "user", "content": "q2"}]
        r3 = conv.run(msgs, TOOLS, "m")
        assert r3["text"] == "step3"
    finally:
        conv.close()

    totals = _payload()["usage_totals"]
    assert totals["hermes-c-s1"]["summed_tokens"] == 10
    assert totals["hermes-c-s2"]["summed_tokens"] == 20
    assert totals["hermes-c-s3"]["summed_tokens"] == 30


def test_atomic_resume_handoff_preserves_chunk_order_and_attribution(tmp_path, monkeypatch):
    """Concurrent reader updates across the resume_held rebind boundary must
    neither reorder session.updates chunks (ABC, never BAC) nor misattribute
    pre-rebind usage frames to the new session ID."""
    current = {"sid": "hermes-handoff-old"}
    monkeypatch.setattr(_CAPTURE, lambda: (current["sid"], ""))
    conv = _make(tmp_path, {"script": [[
        {"text": "A"},
        {"usage": {"used": 10, "size": 1_048_576}},
        {"call": {"name": "fetch", "arguments": {"k": "1"}}},
        {"usage": {"used": 5, "size": 1_048_576}},
        {"text": "C"},
    ]]})
    msgs: list[dict] = [{"role": "user", "content": "q1"}]
    try:
        r1 = conv.run(msgs, TOOLS, "m")
        assert r1["text"] == "A"
        call = r1["tool_calls"][0]
        session = conv.session
        conn = conv.conn
        assert session is not None and conn is not None

        # Intercept rebind_usage right before it takes _usage_lock and inject
        # chunk B + usage 20 on another thread via the real AcpConnection
        # _handle_update path while the old binding and prompt_active=True hold.
        orig_rebind = session.rebind_usage
        injected = threading.Event()

        def racing_rebind(hermes_session_id: str, model: str):
            if not injected.is_set():
                injected.set()
                err: list[BaseException] = []

                def reader_push() -> None:
                    try:
                        conn._handle_update({
                            "sessionId": session.session_id,
                            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "B"}},
                        })
                        conn._handle_update({
                            "sessionId": session.session_id,
                            "update": {"sessionUpdate": "usage_update", "used": 20, "size": 1_048_576},
                        })
                    except BaseException as exc:  # pragma: no cover
                        err.append(exc)

                t = threading.Thread(target=reader_push)
                t.start()
                t.join(5)
                assert not err
            return orig_rebind(hermes_session_id, model)

        monkeypatch.setattr(session, "rebind_usage", racing_rebind)
        current["sid"] = "hermes-handoff-new"
        msgs = [
            *msgs,
            {"role": "assistant", "content": r1["text"], "tool_calls": [
                {"id": call.id, "type": "function", "function": {"name": call.name, "arguments": "{}"}}
            ]},
            {"role": "tool", "tool_call_id": call.id, "content": "ok"},
        ]
        r2 = conv.run(msgs, TOOLS, "m")
        assert r1["text"] + r2["text"] == "ABC"
    finally:
        conv.close()

    totals = _payload()["usage_totals"]
    assert totals["hermes-handoff-old"]["summed_tokens"] == 30
    assert totals["hermes-handoff-old"]["frames_observed"] == 2
    assert totals["hermes-handoff-new"]["summed_tokens"] == 5
    assert totals["hermes-handoff-new"]["frames_observed"] == 1


def test_available_gateway_lookup_failure_fails_closed_even_with_stale_env(tmp_path, monkeypatch):
    """With gateway.session_context present, a runtime lookup exception on a
    non-delegated request MUST fail closed (dropped_no_session_identity) and
    never attribute to process-global HERMES_SESSION_ID — even after an earlier
    valid turn on the same Conversation."""
    gw = types.ModuleType("gateway")
    setattr(gw, "__path__", [])
    sc = types.ModuleType("gateway.session_context")
    state = {"fail": False, "sid": "hermes-live-gateway-id"}

    def fake_get_session_env(name: str, default: str = "") -> str:
        if state["fail"]:
            raise RuntimeError("session context unavailable")
        if name == "HERMES_SESSION_ID":
            return state["sid"]
        return default

    setattr(sc, "get_session_env", fake_get_session_env)
    agent_pkg = types.ModuleType("agent")
    setattr(agent_pkg, "__path__", [])
    delegation = types.ModuleType("agent.delegation_context")
    setattr(delegation, "is_delegated_child_context", lambda: False)
    constants = types.ModuleType("hermes_constants")
    setattr(constants, "get_hermes_home", lambda: tmp_path / "hermes-home")
    setattr(constants, "apply_subprocess_home_env", lambda env: True)

    monkeypatch.setitem(sys.modules, "gateway", gw)
    monkeypatch.setitem(sys.modules, "gateway.session_context", sc)
    monkeypatch.setitem(sys.modules, "agent", agent_pkg)
    monkeypatch.setitem(sys.modules, "agent.delegation_context", delegation)
    monkeypatch.setitem(sys.modules, "hermes_constants", constants)
    monkeypatch.setenv("HERMES_SESSION_ID", "stale-global-env-id")

    conv = _make(tmp_path, {"script": [
        [{"usage": {"used": 100, "size": 1_048_576}}, {"text": "turn1"}],
        [{"usage": {"used": 250, "size": 1_048_576}}, {"text": "turn2"}],
    ]})
    msgs: list[dict] = [{"role": "user", "content": "q1"}]
    try:
        r1 = conv.run(msgs, TOOLS, "m")
        assert r1["text"] == "turn1"
        state["fail"] = True
        msgs = [*msgs, {"role": "assistant", "content": r1["text"]}, {"role": "user", "content": "q2"}]
        r2 = conv.run(msgs, TOOLS, "m")
        assert r2["text"] == "turn2"
    finally:
        conv.close()

    payload = _payload()
    assert set(payload["usage_totals"]) == {"hermes-live-gateway-id"}
    assert payload["usage_totals"]["hermes-live-gateway-id"]["summed_tokens"] == 100
    assert "stale-global-env-id" not in json.dumps(payload)
    assert payload["usage_drop_counters"]["frames_seen"] == 2
    assert payload["usage_drop_counters"]["dropped_no_session_identity"] == 1


def test_parked_admitted_usage_flushes_on_supersede_and_cancel_and_close(tmp_path, monkeypatch):
    """Frames admitted while a tool is parked must persist when the session is
    retired by supersede, cancel, or close — never silently abandoned."""
    current = {"sid": "hermes-retire-old"}
    monkeypatch.setattr(_CAPTURE, lambda: (current["sid"], ""))

    # 1) Supersede while parked.
    conv1 = _make(tmp_path, {"script": [
        [{"usage": {"used": 10, "size": 1_048_576}}, {"call": {"name": "fetch", "arguments": {"k": "1"}}}],
        [{"usage": {"used": 40, "size": 1_048_576}}, {"text": "superseded-ok"}],
    ]})
    try:
        r1 = conv1.run([{"role": "user", "content": "q1"}], TOOLS, "m")
        assert len(r1["tool_calls"]) == 1
        assert conv1.session is not None and conv1.conn is not None
        conv1.conn._handle_update({
            "sessionId": conv1.session.session_id,
            "update": {"sessionUpdate": "usage_update", "used": 20, "size": 1_048_576},
        })
        current["sid"] = "hermes-retire-new"
        r2 = conv1.run([{"role": "user", "content": "new user turn"}], TOOLS, "m")
        assert r2["text"] == "superseded-ok"
        totals = _payload()["usage_totals"]
        assert totals["hermes-retire-old"]["summed_tokens"] == 30
        assert totals["hermes-retire-old"]["frames_observed"] == 2
        assert totals["hermes-retire-new"]["summed_tokens"] == 40
    finally:
        conv1.close()

    # 2) Cancel and close while parked.
    for action, sid in (("cancel", "hermes-parked-cancel"), ("close", "hermes-parked-close")):
        current["sid"] = sid
        conv2 = _make(tmp_path / action, {"script": [
            [{"usage": {"used": 10, "size": 1_048_576}}, {"call": {"name": "fetch", "arguments": {"k": "2"}}}],
        ]})
        try:
            r = conv2.run([{"role": "user", "content": "q"}], TOOLS, "m")
            assert len(r["tool_calls"]) == 1
            assert conv2.session is not None and conv2.conn is not None
            conv2.conn._handle_update({
                "sessionId": conv2.session.session_id,
                "update": {"sessionUpdate": "usage_update", "used": 20, "size": 1_048_576},
            })
            if action == "cancel":
                conv2.cancel()
            else:
                conv2.close()
            entry = _payload()["usage_totals"][sid]
            assert entry["summed_tokens"] == 30
            assert entry["frames_observed"] == 2
        finally:
            conv2.close()


def test_real_gateway_unbound_context_and_import_error_fail_closed_with_stale_env(
    tmp_path, monkeypatch
):
    """When gateway.session_context is present (with ContextVar-backed
    bound_session_env + env-fallback get_session_env), an UNBOUND context
    must fail closed even when HERMES_SESSION_ID is set in os.environ; a
    non-ImportError import failure must likewise fail closed."""
    import contextvars
    import importlib

    conv_mod = importlib.import_module("antigravity_acp_mcp.conversation")

    unset = object()
    ctx_sid: contextvars.ContextVar[object] = contextvars.ContextVar(
        "TEST_HERMES_SESSION_ID", default=unset
    )

    gw = types.ModuleType("gateway")
    setattr(gw, "__path__", [])
    sc = types.ModuleType("gateway.session_context")

    def bound_session_env(name: str) -> str:
        if name == "HERMES_SESSION_ID":
            val = ctx_sid.get()
            return "" if val is unset else str(val or "")
        return ""

    def get_session_env(name: str, default: str = "") -> str:
        if name == "HERMES_SESSION_ID":
            val = ctx_sid.get()
            if val is not unset:
                return str(val or "")
            return os.getenv(name, default)
        return os.getenv(name, default)

    setattr(sc, "bound_session_env", bound_session_env)
    setattr(sc, "get_session_env", get_session_env)
    agent_pkg = types.ModuleType("agent")
    setattr(agent_pkg, "__path__", [])
    delegation = types.ModuleType("agent.delegation_context")
    setattr(delegation, "is_delegated_child_context", lambda: False)
    constants = types.ModuleType("hermes_constants")
    setattr(constants, "get_hermes_home", lambda: tmp_path / "hermes-home")
    setattr(constants, "apply_subprocess_home_env", lambda env: True)

    monkeypatch.setitem(sys.modules, "gateway", gw)
    monkeypatch.setitem(sys.modules, "gateway.session_context", sc)
    monkeypatch.setitem(sys.modules, "agent", agent_pkg)
    monkeypatch.setitem(sys.modules, "agent.delegation_context", delegation)
    monkeypatch.setitem(sys.modules, "hermes_constants", constants)
    monkeypatch.setenv("HERMES_SESSION_ID", "stale-other-conversation")

    # 1) Unbound ContextVar with stale os.environ["HERMES_SESSION_ID"]:
    #    must fail closed as dropped_no_session_identity, never attribute to stale env.
    def run_unbound() -> None:
        assert conv_mod._capture_hermes_session_id() == ""
        conv = _make(tmp_path / "unbound", {"script": [
            [{"usage": {"used": 123, "size": 1_048_576}}, {"text": "unbound-ok"}],
        ]})
        try:
            res = conv.run([{"role": "user", "content": "q"}], TOOLS, "m")
            assert res["text"] == "unbound-ok"
            assert res["usage"] is not None  # adapter-local estimate; frames stay out
        finally:
            conv.close()

    contextvars.Context().run(run_unbound)
    payload = _payload()
    assert "stale-other-conversation" not in json.dumps(payload)
    assert payload.get("usage_totals", {}) == {}
    assert payload["usage_drop_counters"]["frames_seen"] == 1
    assert payload["usage_drop_counters"]["dropped_no_session_identity"] == 1

    # 2) Bound ContextVar with stale os.environ still set: attributes to bound ID.
    def run_bound() -> None:
        tok = ctx_sid.set("live-bound-session")
        try:
            assert conv_mod._capture_hermes_session_id() == "live-bound-session"
            conv = _make(tmp_path / "bound", {"script": [
                [{"usage": {"used": 50, "size": 1_048_576}}, {"text": "bound-ok"}],
            ]})
            try:
                res = conv.run([{"role": "user", "content": "q2"}], TOOLS, "m")
                assert res["text"] == "bound-ok"
            finally:
                conv.close()
        finally:
            ctx_sid.reset(tok)

    contextvars.Context().run(run_bound)
    payload = _payload()
    assert set(payload["usage_totals"]) == {"live-bound-session"}
    assert payload["usage_totals"]["live-bound-session"]["summed_tokens"] == 50

    # 3) Non-ImportError failure when importing gateway.session_context must fail closed.
    broken_dir = tmp_path / "broken_gw"
    gw_dir = broken_dir / "gateway"
    gw_dir.mkdir(parents=True)
    (gw_dir / "__init__.py").write_text("", encoding="utf-8")
    (gw_dir / "session_context.py").write_text(
        "raise RuntimeError('gateway session_context crashed during import')\n",
        encoding="utf-8",
    )
    monkeypatch.delitem(sys.modules, "gateway", raising=False)
    monkeypatch.delitem(sys.modules, "gateway.session_context", raising=False)
    monkeypatch.syspath_prepend(str(broken_dir))
    assert conv_mod._capture_hermes_session_id() == ""


def test_retirement_barrier_seals_late_callback_against_post_drain_admission(tmp_path):
    """If an in-flight on_update callback already holds the handler reference
    across AcpConnection.detach_session and runs after release() finishes its
    final drain, the terminal admission seal prevents stranding a pending frame."""
    import importlib

    perm_mod = importlib.import_module("antigravity_acp_mcp.permission")
    sess_mod = importlib.import_module("antigravity_acp_mcp.session")

    conv = Conversation("k-barrier", lambda *_a: None, cwd=str(tmp_path))
    conn = AcpConnection(sys.executable, ["-c", "pass"], str(tmp_path))
    conn._proc = types.SimpleNamespace(stdin=types.SimpleNamespace(closed=True))  # type: ignore[assignment]
    gate = perm_mod.PermissionGate("srv", ())
    session = sess_mod.AcpSession(conn, "native-barrier", gate)
    session.prompt_active = True
    session.rebind_usage("hermes-barrier-sess", "m")

    callback_entered = threading.Event()
    allow_callback = threading.Event()
    release_flushed = threading.Event()

    def paused_on_update(update: dict) -> None:
        callback_entered.set()
        assert allow_callback.wait(timeout=5.0)
        if update.get("sessionUpdate") == "usage_update":
            session.record_usage_update(update)

    conn.attach_session(session.session_id, paused_on_update, gate.decide)

    orig_flush = conv._flush_usage

    def spy_flush(entries: list) -> None:
        orig_flush(entries)
        release_flushed.set()

    conv._flush_usage = spy_flush  # type: ignore[method-assign]

    reader_done = threading.Event()

    def run_reader() -> None:
        try:
            conn._handle_update({
                "sessionId": session.session_id,
                "update": {"sessionUpdate": "usage_update", "used": 77, "size": 1_048_576},
            })
        finally:
            reader_done.set()

    rt = threading.Thread(target=run_reader, daemon=True)
    rt.start()
    assert callback_entered.wait(timeout=5.0)

    # Simulate an expired prompt join: session is still prompt_active, no thread left.
    with conv.lock:
        conv.conn = conn
        conv.session = session
        conv.prompt_thread = None
        retired_usage = conv._retire("superseded")

    assert retired_usage == []
    assert release_flushed.wait(timeout=5.0)

    # Now unblock the late in-flight callback: admission must be sealed,
    # leaving zero stranded frames in _pending_usage.
    allow_callback.set()
    assert reader_done.wait(timeout=5.0)
    _, leftover = session.drain_usage()
    assert leftover == []
    assert _payload() == {}
