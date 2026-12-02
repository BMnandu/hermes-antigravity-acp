"""Issue #116: mid-turn mux quota exhaustion in the Parked-MCP engine.

Credential-free throughout (fake ACP children; the lane E2E drives the real
``scripts/antigravity-acp-mux.py`` against two fake account lanes).  Pins:

1. an in-band quota failure (no ``429`` on stderr) drops the warm child bound
   to the quarantined lane, so the next spawn binds a healthy lane — the core
   bug: without ``drop_conn`` the retired conversation kept the pinned lane;
2. bounded in-turn failover retries on the healthy lane and the replay keeps
   ``<ACTIVE_REQUEST_PROGRESS>`` plus the duplicate-tool guard;
3. replay-suppressed (native tool activity), user cancellation, a shared
   failover deadline, and an exhausted retry budget never replay: the typed
   error surfaces to Hermes Core unchanged.
"""

import importlib.util
import json
import re
import sys
import threading
import time
from pathlib import Path

import pytest

from antigravity_acp_mcp.acp_connection import AcpConnection
from antigravity_acp_mcp.client import MAX_FAILOVERS_ENV, max_failovers
from antigravity_acp_mcp.conversation import (
    GUARD_TEXT,
    CancelledByUser,
    Conversation,
    ProviderError,
    RateLimited,
)

from ._support import FAKE_AGY as FAKE, SYS, TOOLS, asst, events, tool_rows

ROOT = Path(__file__).resolve().parents[2]
MUX_ENTRY = ROOT / "scripts" / "antigravity-acp-mux.py"

_spec = importlib.util.spec_from_file_location("acp_mux_guard_116", MUX_ENTRY)
assert _spec is not None and _spec.loader is not None
acp_mux_guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(acp_mux_guard)

U1 = {"role": "user", "content": "check a"}
QUOTA_HEAD = ("Usage Limit Reached\n\n"
              "You have reached your current quota for this period.")


def _wire_error(kind: str, replay_safe: bool) -> dict:
    """The EXACT JSON-RPC error object the mux guard puts on the wire (contract lock)."""
    line = acp_mux_guard._inband_provider_error(1, kind, QUOTA_HEAD, replay_safe)
    return json.loads(line)["error"]


QUOTA_RETRYABLE = _wire_error("quota", True)
QUOTA_REPLAY_SUPPRESSED = _wire_error("quota", False)
AUTH_ERROR = {"code": -32001, "message": "Authentication failed: access token expired"}
GENERIC_ERROR = {"code": -32603, "message": "internal error: upstream session vanished"}


def _make_tracked_conv(tmp_path: Path, script: list, **kw):
    """Conversation over fake_agy with every spawned child recorded."""
    log = tmp_path / "agy.log"
    behaviour = json.dumps({"script": script, "log": str(log), "new_delay": 0})
    conns: list[AcpConnection] = []

    def spawn(key: str, cwd: str) -> AcpConnection:
        conn = AcpConnection(sys.executable, [FAKE, behaviour], cwd)
        try:
            conn.start()
            conn.initialize()
        except BaseException:
            conn.close()
            raise
        conns.append(conn)
        return conn

    return Conversation("k1", spawn, **kw), log, conns


def _prompts(log: Path) -> list[dict]:
    return [e for e in events(log) if e["ev"] == "prompt"]


# ------------------------------------------------------ error classification


def test_inband_quota_rpc_error_drops_the_warm_child(tmp_path):
    # The core #116 bug: an in-band quota error with NO 429 on stderr must
    # still retire the warm child, or the next turn stays pinned to the
    # quarantined lane.  max_failovers=0 isolates the drop from the retry.
    conv, log, conns = _make_tracked_conv(
        tmp_path, [[{"error": QUOTA_RETRYABLE}]], max_failovers=0)
    try:
        with pytest.raises(RateLimited):
            conv.run([SYS, U1], TOOLS, "m")
        assert conv.conn is None
        assert conns[0]._proc is not None and conns[0]._proc.poll() is not None
        assert len(_prompts(log)) == 1
    finally:
        conv.close()


def test_generic_rpc_error_keeps_the_warm_child(tmp_path):
    # No provider-failure signature: the lane is healthy, the child stays warm.
    conv, log, conns = _make_tracked_conv(
        tmp_path, [[{"error": GENERIC_ERROR}]], max_failovers=1)
    try:
        with pytest.raises(ProviderError) as info:
            conv.run([SYS, U1], TOOLS, "m")
        assert not isinstance(info.value, RateLimited)
        assert conv.conn is not None and conv.conn._proc.poll() is None
        assert len(_prompts(log)) == 1
    finally:
        conv.close()


def test_auth_rpc_error_drops_child_without_failover(tmp_path):
    conv, log, conns = _make_tracked_conv(
        tmp_path, [[{"error": AUTH_ERROR}], [{"text": "MUST NOT RUN"}]], max_failovers=1)
    try:
        with pytest.raises(ProviderError) as info:
            conv.run([SYS, U1], TOOLS, "m")
        assert not isinstance(info.value, RateLimited)  # auth is not quota-retryable
        assert conv.conn is None
        assert len(_prompts(log)) == 1
        assert len(conns) == 1
    finally:
        conv.close()


# ------------------------------------------------------------- failover loop


def test_failover_replays_with_active_request_progress_and_guard(tmp_path):
    # Turn 1 parks a tool call; the resume then hits the in-band quota error.
    # The bounded failover spawns a fresh child, replays the turn, keeps the
    # completed tool round in <ACTIVE_REQUEST_PROGRESS>, and the re-armed
    # duplicate-tool guard refuses the model's re-issued identical call.
    conv, log, conns = _make_tracked_conv(tmp_path, [
        [{"call": {"name": "fetch", "arguments": {"k": "a"}}},
         {"error": QUOTA_RETRYABLE}],
        [{"call": {"name": "fetch", "arguments": {"k": "a"}}}, {"text": "done"}],
    ])
    try:
        msgs = [SYS, U1]
        r1 = conv.run(msgs, TOOLS, "m")
        assert [c.arguments for c in r1["tool_calls"]] == [{"k": "a"}]
        msgs += [asst(r1["tool_calls"]), *tool_rows(r1["tool_calls"], ["A"])]
        r2 = conv.run(msgs, TOOLS, "m")  # quota mid-resume -> in-run failover
        assert r2["text"] == "done" and r2["tool_calls"] == []
        prompts = _prompts(log)
        assert [p["n"] for p in prompts] == [0, 1]
        # fresh child => fresh session/new (the fake restarts its sid counter per process)
        assert len([e for e in events(log) if e["ev"] == "new"]) == 2
        assert "<ACTIVE_REQUEST_PROGRESS>" in prompts[1]["text"]
        assert "A" in prompts[1]["text"]  # the completed tool result is carried
        answers = [e for e in events(log) if e["ev"] == "answer"]
        assert answers[-1]["isError"] and GUARD_TEXT in answers[-1]["text"]
        assert len(conns) == 2  # the quarantined child was replaced, not reused
    finally:
        conv.close()


def test_replay_suppressed_quota_error_never_replays(tmp_path):
    # Native tool activity already happened: the mux deliberately withholds
    # the retryable marker.  The lane is still dropped (quarantined), but the
    # turn surfaces to Hermes Core without any replay attempt.
    conv, log, conns = _make_tracked_conv(tmp_path, [
        [{"error": QUOTA_REPLAY_SUPPRESSED}],
        [{"text": "MUST NOT RUN"}],
    ])
    try:
        with pytest.raises(ProviderError) as info:
            conv.run([SYS, U1], TOOLS, "m")
        assert not isinstance(info.value, RateLimited)
        assert "automatic replay is suppressed" in str(info.value)
        assert len(_prompts(log)) == 1
        assert len(conns) == 1
        assert conv.conn is None
    finally:
        conv.close()


def test_user_cancellation_never_replays(tmp_path):
    conv, log, conns = _make_tracked_conv(tmp_path, [
        [{"silent": 20}],
        [{"text": "MUST NOT RUN"}],
    ])
    try:
        token = threading.Event()
        err: dict = {}

        def go():
            try:
                conv.run([SYS, U1], TOOLS, "m", token)
            except BaseException as exc:  # noqa: BLE001 - captured for assertions
                err["exc"] = exc

        thread = threading.Thread(target=go)
        thread.start()
        time.sleep(0.8)
        token.set()
        thread.join(15)
        assert isinstance(err.get("exc"), CancelledByUser)
        assert len(_prompts(log)) == 1
        assert len(conns) == 1
    finally:
        conv.close()


def test_retry_budget_exhaustion_surfaces_after_bounded_attempts(tmp_path):
    # Default budget is ONE failover: two attempts total, then RateLimited
    # surfaces to Hermes Core (which may fall back to another provider).
    conv, log, conns = _make_tracked_conv(tmp_path, [
        [{"error": QUOTA_RETRYABLE}],
        [{"error": QUOTA_RETRYABLE}],
        [{"text": "MUST NOT RUN"}],
    ])
    try:
        with pytest.raises(RateLimited):
            conv.run([SYS, U1], TOOLS, "m")
        assert len(_prompts(log)) == 2
        assert len(conns) == 2
    finally:
        conv.close()


def test_shared_failover_deadline_stops_retry(tmp_path):
    # One deadline bounds the TOTAL wall time of run() across all attempts;
    # an already-expired budget must surface the error with zero failovers.
    conv, log, conns = _make_tracked_conv(tmp_path, [
        [{"error": QUOTA_RETRYABLE}],
        [{"text": "MUST NOT RUN"}],
    ], failover_deadline=0.0)
    try:
        with pytest.raises(RateLimited):
            conv.run([SYS, U1], TOOLS, "m")
        assert len(_prompts(log)) == 1
        assert len(conns) == 1
    finally:
        conv.close()


def test_max_failovers_is_hard_capped():
    assert Conversation("k", lambda key, cwd: None, max_failovers=5).max_failovers == 2
    assert Conversation("k", lambda key, cwd: None, max_failovers=-3).max_failovers == 0


def test_max_failovers_env_config(monkeypatch):
    monkeypatch.delenv(MAX_FAILOVERS_ENV, raising=False)
    assert max_failovers() == 1
    monkeypatch.setenv(MAX_FAILOVERS_ENV, "0")
    assert max_failovers() == 0
    monkeypatch.setenv(MAX_FAILOVERS_ENV, "nonsense")
    assert max_failovers() == 1


# ------------------------------------------------- mux lane E2E (two lanes)


_LANE_FAKE_HEAD = "#!/usr/bin/env python3\nimport json, os, sys\n\n"
_LANE_FAKE_BODY = r'''
lane = os.path.basename(os.environ.get("HOME", "").rstrip("/")) or "unknown"

def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()

def log(row):
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")

log({"event": "start", "lane": lane})
for line in sys.stdin:
    msg = json.loads(line)
    method, rid = msg.get("method"), msg.get("id")
    if method == "initialize":
        emit({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1,
              "agentCapabilities": {"mcpCapabilities": {"http": True}}}})
    elif method == "session/new":
        log({"event": "new", "lane": lane})
        emit({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "s-" + lane}})
    elif method == "session/prompt":
        text = "".join(b.get("text", "") for b in msg["params"].get("prompt", [])
                       if b.get("type") == "text")
        log({"event": "prompt", "lane": lane, "text": text})
        chunk = ("Usage Limit Reached\n\nYou have reached your current quota for this period."
                 if lane == "lane-a" else "all done")
        emit({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "s-" + lane,
              "update": {
            "sessionUpdate": "agent_message_chunk",
            "content": {"type": "text", "text": chunk}}}})
        emit({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}})
    elif rid is not None:
        # any other request (config knobs etc.): accept without opinion
        emit({"jsonrpc": "2.0", "id": rid, "result": {}})
'''


def _mux_harness(tmp_path: Path):
    """Real mux entrypoint over two fake account lanes (lane-a exhausts quota).

    Priority tiers make binding deterministic: tier 0 (lane-a) first, tier 5
    (lane-b) only once lane-a is quarantined.  The wrapper script re-exports
    the operator ``ACP_MUX_*`` layout because the parked child env drops it.
    """
    lane_log = tmp_path / "lanes.log"
    fake = tmp_path / "fake-lane-acp.py"
    fake.write_text(_LANE_FAKE_HEAD + "LOG = " + repr(str(lane_log)) + "\n" + _LANE_FAKE_BODY,
                    encoding="utf-8")
    fake.chmod(0o755)
    for name in ("lane-a", "lane-b"):
        (tmp_path / name).mkdir()
    registry = tmp_path / "accounts.json"
    registry.write_text(json.dumps({"accounts": [
        {"home": str(tmp_path / "lane-a"), "label": "lane-a", "priority": 0},
        {"home": str(tmp_path / "lane-b"), "label": "lane-b", "priority": 5},
    ]}), encoding="utf-8")
    state = tmp_path / "state.json"
    muxlog = tmp_path / "mux.log"
    wrapper = tmp_path / "mux-launch.sh"
    wrapper.write_text(
        "#!/bin/sh\n"
        f"export ACP_MUX_PAR='{fake}'\n"
        f"export ACP_MUX_ACCOUNTS='{registry}'\n"
        f"export ACP_MUX_STATE='{state}'\n"
        f"export ACP_MUX_LOG='{muxlog}'\n"
        f"export ACP_MUX_HOME='{tmp_path / 'control-home'}'\n"
        f"exec {sys.executable} '{MUX_ENTRY}' \"$@\"\n",
        encoding="utf-8")
    wrapper.chmod(0o755)
    conns: list[AcpConnection] = []

    def spawn(key: str, cwd: str) -> AcpConnection:
        conn = AcpConnection(str(wrapper), [], cwd,
                             mux_env={"ACP_MUX_AFFINITY": key} if key else None)
        try:
            conn.start()
            conn.initialize()
        except BaseException:
            conn.close()
            raise
        conns.append(conn)
        return conn

    return spawn, conns, state, muxlog, lane_log


def _bound_lanes(muxlog: Path) -> list[str]:
    return re.findall(r"bound account (\S+) ", muxlog.read_text(encoding="utf-8"))


def _lane_prompts(lane_log: Path) -> list[str]:
    rows = [json.loads(line) for line in lane_log.read_text(encoding="utf-8").splitlines()]
    return [r["lane"] for r in rows if r.get("event") == "prompt"]


def test_mux_e2e_inband_quota_drops_quarantined_lane_and_next_turn_binds_healthy_lane(tmp_path):
    spawn, conns, state, muxlog, lane_log = _mux_harness(tmp_path)
    conv = Conversation("k1", spawn, max_failovers=0)
    try:
        with pytest.raises(RateLimited):
            conv.run([SYS, U1], TOOLS, "m")
        # The warm mux child bound to the quarantined lane must be gone even
        # though its stderr never carried a 429 line (issue #116 core bug).
        assert conns[0]._proc is not None and conns[0]._proc.poll() is not None
        health = json.loads(state.read_text(encoding="utf-8"))["accounts"]
        assert any(r.get("reason") == "quota" and r.get("label") == "lane-a"
                   for r in health.values())
        assert "quarantine lane-a: quota" in muxlog.read_text(encoding="utf-8")
        # Next turn: a fresh mux binds the healthy lane and the turn completes.
        r = conv.run([SYS, U1], TOOLS, "m")
        assert r["text"] == "all done"
    finally:
        conv.close()
    assert len(conns) == 2
    assert _bound_lanes(muxlog) == ["lane-a", "lane-b"]
    assert _lane_prompts(lane_log) == ["lane-a", "lane-b"]


def test_mux_e2e_bounded_failover_switches_lanes_within_one_turn(tmp_path):
    spawn, conns, state, muxlog, lane_log = _mux_harness(tmp_path)
    conv = Conversation("k1", spawn)  # default bounded failover: one retry
    try:
        r = conv.run([SYS, U1], TOOLS, "m")
        assert r["text"] == "all done"  # Hermes never sees the intermediate failure
    finally:
        conv.close()
    assert len(conns) == 2
    assert _bound_lanes(muxlog) == ["lane-a", "lane-b"]
    assert _lane_prompts(lane_log) == ["lane-a", "lane-b"]
    health = json.loads(state.read_text(encoding="utf-8"))["accounts"]
    assert any(r.get("reason") == "quota" and r.get("label") == "lane-a"
               for r in health.values())


def test_parked_mux_env_allowlist_and_model_propagation(tmp_path):
    """ACP_MUX_MODEL is allowlisted in MUX_ENV_KEYS and omitted for sentinel names."""
    from antigravity_acp_mcp.acp_connection import MUX_ENV_KEYS
    from antigravity_acp_mcp.client import _spawn_factory

    assert "ACP_MUX_MODEL" in MUX_ENV_KEYS
    with pytest.raises(ValueError, match="not a permitted mux control variable"):
        AcpConnection(sys.executable, ["-c", "pass"], str(tmp_path), mux_env={"ACP_MUX_EVIL": "1"})

    env_log = tmp_path / "parked_env.jsonl"
    fake = tmp_path / "fake_parked_init.py"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"LOG = {str(env_log)!r}\n"
        "with open(LOG, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'has': 'ACP_MUX_MODEL' in os.environ, 'val': os.environ.get('ACP_MUX_MODEL')}) + '\\n')\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if msg.get('method') == 'initialize':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'protocolVersion': 1}}), flush=True)\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    spawn = _spawn_factory(sys.executable, [str(fake)])
    for req_model in (None, "", "antigravity-acp", "antigravity-acp-mcp", "fake-model-pro"):
        conn = spawn("k-env", str(tmp_path), model=req_model)
        conn.close()

    rows = [json.loads(line) for line in env_log.read_text(encoding="utf-8").splitlines()]
    assert rows == [
        {"has": False, "val": None},
        {"has": False, "val": None},
        {"has": False, "val": None},
        {"has": False, "val": None},
        {"has": True, "val": "fake-model-pro"},
    ]


def test_parked_conversation_respawns_on_model_change_and_fails_over_on_model_unsupported(tmp_path):
    """Parked Conversation respawns on model switch and fails over on ModelUnsupported."""
    from antigravity_acp_mcp.conversation import ModelUnsupported

    env_log = tmp_path / "conv_env.jsonl"
    fake = tmp_path / "fake_parked_conv.py"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        f"LOG = {str(env_log)!r}\n"
        f"CNT = pathlib.Path({str(tmp_path / 'cnt.txt')!r})\n"
        "idx = int(CNT.read_text()) + 1 if CNT.exists() else 1\n"
        "CNT.write_text(str(idx))\n"
        "with open(LOG, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'idx': idx, 'model_env': os.environ.get('ACP_MUX_MODEL')}) + '\\n')\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    rid, method = msg.get('id'), msg.get('method')\n"
        "    if method == 'initialize':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': 1, 'agentCapabilities': {'mcpCapabilities': {'http': True}}}}), flush=True)\n"
        "    elif method == 'session/new':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'sessionId': f's-{idx}'}}), flush=True)\n"
        "    elif method == 'session/prompt':\n"
        "        if idx == 2:\n"
        "            print(json.dumps({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32602, 'message': 'unsupported model: fake-model-pro'}}), flush=True)\n"
        "        else:\n"
        "            print(json.dumps({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': f's-{idx}', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': f'reply-{idx}'}}}}), flush=True)\n"
        "            print(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'stopReason': 'end_turn'}}), flush=True)\n"
        "    elif rid is not None:\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {}}), flush=True)\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    conns: list[AcpConnection] = []

    def spawn(key: str, cwd: str, model: str | None = None) -> AcpConnection:
        mux_env = {"ACP_MUX_AFFINITY": key}
        if model:
            mux_env["ACP_MUX_MODEL"] = model
        conn = AcpConnection(sys.executable, [str(fake)], cwd, mux_env=mux_env)
        conn.start()
        conn.initialize()
        conns.append(conn)
        return conn

    # Turn 1 uses fake-model-shared (idx 1); turn 2 switches to fake-model-pro,
    # triggering a respawn (idx 2) which fails with ModelUnsupported and fails over (idx 3).
    conv = Conversation("k-model", spawn, max_failovers=1)
    try:
        r1 = conv.run([SYS, U1], TOOLS, "fake-model-shared")
        assert r1["text"] == "reply-1"
        r2 = conv.run([SYS, U1], TOOLS, "fake-model-pro")
        assert r2["text"] == "reply-3"
    finally:
        conv.close()

    rows = [json.loads(line) for line in env_log.read_text(encoding="utf-8").splitlines()]
    assert rows == [
        {"idx": 1, "model_env": "fake-model-shared"},
        {"idx": 2, "model_env": "fake-model-pro"},
        {"idx": 3, "model_env": "fake-model-pro"},
    ]
    assert conns[0]._proc is not None and conns[0]._proc.poll() is not None
    assert conns[1]._proc is not None and conns[1]._proc.poll() is not None

    # With max_failovers=0, ModelUnsupported surfaces directly instead of retrying.
    (tmp_path / "cnt.txt").write_text("1")
    conv_no_retry = Conversation("k-no-retry", spawn, max_failovers=0)
    try:
        with pytest.raises(ModelUnsupported):
            conv_no_retry.run([SYS, U1], TOOLS, "fake-model-pro")
    finally:
        conv_no_retry.close()
