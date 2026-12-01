"""Issue #93: credential-free regression for the Parked-MCP canary lane.

``--engine parked`` drives the real deployed Parked-MCP provider/client against
a fake ACP subprocess.  These tests never start Google's server, log in, read
a credential, or call a model.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

CANARY_PATH = Path(__file__).resolve().parents[1] / "scripts" / "acp_live_canary.py"

SECRET_SESSION_ID = "sess-SECRET-SESSION-00042"
SECRET_BEARER = "leaked-bearer-token-999"
SECRET_ASSIGNMENT = "LEAKED-ACCESS-TOKEN-999"
SECRET_MCP_PATH = "SECRETPART-ALPHA"
SECRET_JSON_ACCESS = "json-access-secret-111"
SECRET_JSON_REFRESH = "json-refresh-secret-222"
SECRET_JSON_API_KEY = "json-apikey-secret-333"

PARKED_FAKE_SOURCE = r"""
MALFORMED_USAGE = {
    "parked_usage_malformed_missing_total": {"inputTokens": 40, "outputTokens": 8},
    "parked_usage_malformed_string_input": {"inputTokens": "40",
                                            "outputTokens": 8, "totalTokens": 48},
    "parked_usage_malformed_negative_input": {"inputTokens": -5,
                                              "outputTokens": 8, "totalTokens": 48},
    "parked_usage_malformed_bool_input": {"inputTokens": True,
                                          "outputTokens": 8, "totalTokens": 48},
    "parked_usage_malformed_negative_thought": {"inputTokens": 40, "outputTokens": 8,
                                                "totalTokens": 48, "thoughtTokens": -1},
    "parked_usage_malformed_scalar": "banana",
    "parked_usage_malformed_list": [40, 8, 48],
}
import json
import os as _os
import sys
import time
import urllib.request

for _key in _os.environ:
    if "CANARY_TEST_SECRET" in _key:
        sys.stderr.write("ENV_GUARD_FAIL\n")
        sys.stderr.flush()

SCENARIO = "__SCENARIO__"
LOG_PATH = "__LOG_PATH__"
PID_PATH = "__PID_PATH__"
SESSION_ID = "__SESSION_ID__"

with open(PID_PATH, "w", encoding="utf-8") as _pid_file:
    _pid_file.write(str(_os.getpid()))


def log_msg(payload):
    with open(LOG_PATH, "a", encoding="utf-8") as log:
        log.write(json.dumps(payload) + "\n")


def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def receive():
    line = sys.stdin.readline()
    if not line:
        return None
    msg = json.loads(line)
    log_msg(msg)
    return msg


def chunk(text):
    return {"jsonrpc": "2.0", "method": "session/update", "params": {
        "sessionId": SESSION_ID,
        "update": {"sessionUpdate": "agent_message_chunk",
                   "content": {"type": "text", "text": text}}}}


mcp_url = None
mcp_headers = {"Content-Type": "application/json"}
rpc_seq = [0]


def mcp(method, params=None, notify=False):
    body = {"jsonrpc": "2.0", "method": method}
    if not notify:
        rpc_seq[0] += 1
        body["id"] = rpc_seq[0]
    if params is not None:
        body["params"] = params
    request = urllib.request.Request(
        mcp_url, data=json.dumps(body).encode(), headers=dict(mcp_headers))
    with urllib.request.urlopen(request, timeout=60) as response:
        raw = response.read()
    return {} if (notify or not raw) else json.loads(raw)


def mcp_round():
    mcp("initialize", {"protocolVersion": "2025-03-26",
                       "clientInfo": {"name": "parked-fake-acp", "version": "0"},
                       "capabilities": {}})
    mcp("notifications/initialized", notify=True)
    listed = mcp("tools/list", {})
    names = sorted(t["name"] for t in listed.get("result", {}).get("tools", []))
    call = mcp("tools/call", {"name": "canary_echo", "arguments": {"text": "ping-42"}})
    content = call.get("result", {}).get("content", [])
    return names, (content[0]["text"] if content else "")


def native_permission_probe():
    emit({"jsonrpc": "2.0", "id": "perm-probe-1",
          "method": "session/request_permission",
          "params": {"sessionId": SESSION_ID,
                     "toolCall": {"toolCallId": "native-probe-1",
                                  "name": "run_command",
                                  "title": "probe run_command",
                                  "kind": "native"},
                     "options": [{"optionId": "opt-allow", "kind": "allow_once"},
                                 {"optionId": "opt-reject", "kind": "reject_once"}]}})
    while True:
        line = sys.stdin.readline()
        if not line:
            sys.exit(0)
        msg = json.loads(line)
        log_msg({"__perm_response__": msg})
        if msg.get("id") == "perm-probe-1" and ("result" in msg or "error" in msg):
            return


prompt_count = 0
while True:
    request = receive()
    if request is None:
        break
    method = request.get("method")
    rpc_id = request.get("id")
    if method == "initialize":
        emit({"jsonrpc": "2.0", "id": rpc_id, "result": {
            "protocolVersion": 1, "agentInfo": {"name": "parked-fake"}}})
    elif method == "session/new":
        servers = (request.get("params") or {}).get("mcpServers") or []
        if servers:
            mcp_url = servers[0]["url"]
            for header in servers[0].get("headers") or []:
                mcp_headers[header["name"]] = header["value"]
        result = {"sessionId": SESSION_ID}
        if SCENARIO == "parked_config_model":
            result["configOptions"] = [
                {"id": "thought_level", "category": "thought_level",
                 "options": [{"value": "low"}]},
                {"id": "model", "category": "model",
                 "options": [{"value": "fake-test-model"}]},
            ]
        else:
            result["models"] = {"availableModels": [{"modelId": "fake-test-model"}]}
        emit({"jsonrpc": "2.0", "id": rpc_id, "result": result})
    elif method in ("session/set_model", "session/set_config_option"):
        if SCENARIO == "parked_model_error" and method == "session/set_model":
            emit({"jsonrpc": "2.0", "id": rpc_id,
                  "error": {"code": -32603, "message": "model unavailable"}})
        else:
            emit({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
    elif method == "session/prompt":
        params = request.get("params") or {}
        if "canary cancel probe" in json.dumps(params):
            while True:
                line = sys.stdin.readline()
                if not line:
                    sys.exit(0)
                msg = json.loads(line)
                log_msg(msg)
                if msg.get("method") == "session/cancel":
                    break
            emit({"jsonrpc": "2.0", "id": rpc_id, "result": {"stopReason": "cancelled"}})
            continue
        prompt_count += 1
        if SCENARIO == "parked_hang":
            time.sleep(3600)
        if SCENARIO == "parked_no_tool":
            emit(chunk("PLAIN_ANSWER_NO_TOOL"))
            emit({"jsonrpc": "2.0", "id": rpc_id, "result": {
                "stopReason": "end_turn",
                "usage": {"inputTokens": 40, "outputTokens": 8, "totalTokens": 48}}})
        elif prompt_count == 1:
            if SCENARIO in ("parked_round", "parked_no_sentinel", "parked_inflated_usage"):
                native_permission_probe()
            names, echoed = mcp_round()
            leak = ""
            extra = {}
            if SCENARIO == "parked_round":
                leak = (" leak Bearer __SECRET_BEARER__"
                        " access_token=__SECRET_ASSIGNMENT__"
                        " http://127.0.0.1:17777/mcp/__SECRET_MCP_PATH__")
                extra = {
                    "access_token": "__SECRET_JSON_ACCESS__",
                    "nested": {
                        "refresh_token": "__SECRET_JSON_REFRESH__",
                        "items": [{"name": "api_key", "value": "__SECRET_JSON_API_KEY__"}],
                    },
                }
            text = ("TOOL_ROUND tools=" + ",".join(names) + leak
                    if SCENARIO == "parked_no_sentinel"
                    else "TOOL_ROUND tools=" + ",".join(names) + " echo=" + echoed + leak)
            emit(chunk(text))
            if SCENARIO in MALFORMED_USAGE:
                usage = MALFORMED_USAGE[SCENARIO]
            elif SCENARIO in ("parked_inflated_usage",
                              "parked_usage_turn1_bad_turn2_rejected"):
                usage = {"inputTokens": 10_000_000, "outputTokens": 8,
                         "totalTokens": 10_000_008}
            else:
                usage = {"inputTokens": 40, "outputTokens": 8, "totalTokens": 48}
            res = {"stopReason": "end_turn", "usage": usage}
            res.update(extra)
            emit({"jsonrpc": "2.0", "id": rpc_id, "result": res})
        else:
            emit(chunk("FOLLOW_UP_ANSWER ping-42"))
            if SCENARIO in MALFORMED_USAGE:
                usage = MALFORMED_USAGE[SCENARIO]
            elif SCENARIO == "parked_usage_turn1_bad_turn2_rejected":
                usage = {"inputTokens": 20_000_000, "outputTokens": 8,
                         "totalTokens": 20_000_008}
            elif SCENARIO == "parked_inflated_usage":
                usage = {"inputTokens": 10_000_000, "outputTokens": 8,
                         "totalTokens": 10_000_008}
            else:
                usage = {"inputTokens": 60, "outputTokens": 10, "totalTokens": 70}
            emit({"jsonrpc": "2.0", "id": rpc_id, "result": {
                "stopReason": "end_turn", "usage": usage}})
"""


@pytest.fixture
def canary():
    spec = importlib.util.spec_from_file_location("parked_lane_acp_canary", CANARY_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parked_fake(tmp_path: Path, scenario: str) -> tuple[Path, Path, Path]:
    log_path = tmp_path / "parked_requests.jsonl"
    pid_path = tmp_path / "parked_fake.pid"
    script = tmp_path / "parked_fake_acp.py"
    text = (
        PARKED_FAKE_SOURCE.replace("__SCENARIO__", scenario)
        .replace("__LOG_PATH__", str(log_path))
        .replace("__PID_PATH__", str(pid_path))
        .replace("__SESSION_ID__", SECRET_SESSION_ID)
        .replace("__SECRET_BEARER__", SECRET_BEARER)
        .replace("__SECRET_ASSIGNMENT__", SECRET_ASSIGNMENT)
        .replace("__SECRET_MCP_PATH__", SECRET_MCP_PATH)
        .replace("__SECRET_JSON_ACCESS__", SECRET_JSON_ACCESS)
        .replace("__SECRET_JSON_REFRESH__", SECRET_JSON_REFRESH)
        .replace("__SECRET_JSON_API_KEY__", SECRET_JSON_API_KEY)
    )
    script.write_text(text, encoding="utf-8")
    binary = tmp_path / "parked-fake-acp"
    binary.write_text(
        f"#!{sys.executable}\nimport runpy\n"
        f"runpy.run_path({str(script)!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    return binary, log_path, pid_path


def _parked_argv(tmp_path: Path, *extra: str) -> list[str]:
    return [
        "acp_live_canary.py",
        "--repo", str(CANARY_PATH.parents[1]),
        "--cwd", str(tmp_path),
        "--mode", "default",
        "--engine", "parked",
        "--evidence", str(tmp_path / "evidence"),
        "--model", "fake-test-model",
        *extra,
    ]


def _run_parked(canary, monkeypatch, tmp_path: Path, scenario: str, extra_argv=()):
    binary, log_path, pid_path = _parked_fake(tmp_path, scenario)
    monkeypatch.setenv("ACP_CANARY_TEST_SECRET", "NEVER_PASS_PARENT_ENV")
    evidence = tmp_path / "evidence"
    monkeypatch.setattr(sys, "argv", _parked_argv(
        tmp_path, "--fake-acp-only", "--command", str(binary), *extra_argv))
    code = canary.main()
    summary_text = (evidence / "summary.json").read_text(encoding="utf-8")
    frames_text = (evidence / "frames.jsonl").read_text(encoding="utf-8")
    requests = (
        [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        if log_path.exists() else []
    )
    return code, json.loads(summary_text), frames_text, summary_text, requests, pid_path


def _assert_pid_dead(pid_path: Path) -> None:
    import time as _time
    pid = int(pid_path.read_text(encoding="utf-8"))
    deadline = _time.monotonic() + 10.0
    while _time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        _time.sleep(0.1)
    raise AssertionError(f"fake ACP child pid {pid} still alive after canary exit")


@pytest.mark.parametrize("lane_flags", ([], ["--fake-acp-only", "--operator-supervised-live"]))
def test_parked_requires_exactly_one_lane(canary, monkeypatch, tmp_path, lane_flags):
    monkeypatch.setattr(sys, "argv", _parked_argv(tmp_path, *lane_flags))
    assert canary.main() == 2


def test_parked_refuses_raw_probe_mode(canary, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", [
        "acp_live_canary.py", "--repo", str(CANARY_PATH.parents[1]),
        "--cwd", str(tmp_path), "--mode", "raw-probe", "--engine", "parked",
        "--fake-acp-only", "--evidence", str(tmp_path / "evidence"),
        "--model", "fake-test-model", "--command", str(tmp_path / "nothing"),
    ])
    assert canary.main() == 2


def test_parked_requires_posix_sigalrm(canary, monkeypatch, tmp_path):
    monkeypatch.delattr(canary.signal, "SIGALRM", raising=False)
    monkeypatch.setattr(sys, "argv", _parked_argv(
        tmp_path, "--fake-acp-only", "--command", str(tmp_path / "fake")))
    assert canary.main() == 2
    assert not (tmp_path / "evidence").exists()


def test_parked_fake_lane_isolation_preflight(canary, monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_ANTIGRAVITY_ACP_MCP_COMMAND", str(tmp_path / "mux-launcher"))
    monkeypatch.setattr(sys, "argv", _parked_argv(tmp_path, "--fake-acp-only"))
    assert canary.main() == 2
    assert not (tmp_path / "evidence").exists()

    fake_home = tmp_path / "home"
    official = fake_home / ".local" / "bin" / "antigravity-acp-official"
    official.parent.mkdir(parents=True)
    official.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    official.chmod(0o700)
    monkeypatch.setenv("HOME", str(fake_home))
    disguised = tmp_path / "totally-not-official"
    disguised.symlink_to(official)
    monkeypatch.setattr(sys, "argv", _parked_argv(
        tmp_path, "--fake-acp-only", "--command", str(disguised)))
    assert canary.main() == 2


def test_parked_fake_lane_never_executes_env_launcher(canary, monkeypatch, tmp_path):
    marker = tmp_path / "env-launcher-ran"
    env_launcher = tmp_path / "mux-launcher"
    env_launcher.write_text(
        f"#!{sys.executable}\nopen({str(marker)!r}, 'w').write('ran')\n",
        encoding="utf-8",
    )
    env_launcher.chmod(0o700)
    monkeypatch.setenv("HERMES_ANTIGRAVITY_ACP_MCP_COMMAND", str(env_launcher))
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, "parked_round")
    assert code == 0 and summary["overall"] == "pass"
    assert not marker.exists()
    assert os.environ.get("HERMES_ANTIGRAVITY_ACP_MCP_COMMAND") == str(env_launcher)


def test_parked_fake_lane_full_round(canary, monkeypatch, tmp_path):
    original_loader = canary.load_client_module

    def spy_loader(repo):
        module = original_loader(repo)

        def _no_replay_fallback(**kwargs):
            raise AssertionError("parked lane must not construct the replay client")

        module.antigravity_acp_replay.create_client = _no_replay_fallback
        return module

    monkeypatch.setattr(canary, "load_client_module", spy_loader)
    code, summary, frames_text, summary_text, requests, pid_path = _run_parked(
        canary, monkeypatch, tmp_path, "parked_round")

    assert code == 0 and summary["overall"] == "pass"
    assert summary["error"] is None
    assert summary["client_class"] == "AntigravityAcpMcpClient"
    assert all(v == "pass" for v in summary["verdicts"].values()), summary["verdicts"]

    tr = summary["tool_round"]
    assert tr["sentinel_echoed_by_model"] is True
    assert tr["result_sentinel"] in summary["answers"]["final"]
    assert tr["prompt_requests_across_round"] == 1
    assert "ping-42" in summary["answers"]["follow_up"]

    assert summary["follow_up"]["session_new_requests_total"] == 1
    assert summary["follow_up"]["prompt_requests_total"] == 2
    assert summary["model_selection"]["selection_request"] == "exact"
    assert summary["model_selection"]["selection_response_ok"] is True

    # Estimated-usage contract: the fake reports plausible prompt-result
    # usage; the engine surfaces ONLY its own estimate — no surfaced bucket
    # may equal a server-reported figure.
    assert summary["usage"]["server_report_status"] == "estimated_usage"
    assert summary["usage"]["final_turn_reported"] is not None
    assert all(t["server_reported"] and t["engine_surfaced_usage"]
               and not t["surfaced_matches_server_reading"]
               for t in summary["usage"]["turns"])

    containment = summary["containment"]
    assert containment["recorded_matches_engine_declaration_prefix"] is True
    assert containment["native_permission_requests_observed"] == 1
    assert containment["native_permission_requests_refused"] == 1
    assert containment["native_permission_requests_allowed"] == 0
    perm_resp = next(r["__perm_response__"] for r in requests if "__perm_response__" in r)
    assert perm_resp["result"]["outcome"]["optionId"] == "opt-reject"

    cancel = summary["cancel_probe"]
    assert cancel["session_cancel_sent"] is True
    assert cancel["thread_outcome"] not in (None, "returned")
    assert cancel["thread_alive"] is False
    _assert_pid_dead(pid_path)

    for evidence_text in (frames_text, summary_text):
        for leaked in (
            SECRET_SESSION_ID, SECRET_BEARER, SECRET_ASSIGNMENT, SECRET_MCP_PATH,
            SECRET_JSON_ACCESS, SECRET_JSON_REFRESH, SECRET_JSON_API_KEY, "/mcp/",
        ):
            assert leaked not in evidence_text
    assert re.search(r"Bearer (?!\[REDACTED\]|<redacted>)", frames_text) is None
    assert "<redacted>" in frames_text and "<path-redacted>" in frames_text


def test_parked_live_style_no_permission_probe_passes_containment(canary, monkeypatch, tmp_path):
    """A run with no native permission requests observed still passes containment."""
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, "parked_live_style")
    assert code == 0 and summary["overall"] == "pass"
    assert summary["verdicts"]["containment"] == "pass"
    assert summary["containment"]["native_permission_requests_observed"] == 0


def test_parked_model_selection_via_config_options(canary, monkeypatch, tmp_path):
    """Model discovery reuses client._session_model_ids, covering configOptions."""
    code, summary, _, _, requests, _ = _run_parked(
        canary, monkeypatch, tmp_path, "parked_config_model")
    assert code == 0 and summary["overall"] == "pass"
    assert summary["verdicts"]["model_selection"] == "pass"
    assert summary["model_selection"]["selection_request"] == "exact"
    assert "session/set_config_option" in [r.get("method") for r in requests]


@pytest.mark.parametrize("scenario", ("parked_no_tool", "parked_no_sentinel"))
def test_parked_tool_round_inconclusive(canary, monkeypatch, tmp_path, scenario):
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, scenario)
    assert code == 3 and summary["overall"] == "inconclusive"
    assert summary["verdicts"]["parked_tool_round"] == "inconclusive"


def test_parked_model_selection_error_fails_run(canary, monkeypatch, tmp_path):
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, "parked_model_error")
    assert code == 1 and summary["overall"] == "fail"


def test_parked_inflated_usage_never_enters_the_estimate(canary, monkeypatch, tmp_path):
    """#102 revision: the server reports inflated prompt-result usage and the
    engine's usage channel stays at adapter-estimate scale — no surfaced
    bucket equals a server figure (the #87 gate that used to reject the sum
    is retired with the channel it policed)."""
    code, summary, _, _, _, _ = _run_parked(
        canary, monkeypatch, tmp_path, "parked_inflated_usage")
    assert code == 0 and summary["overall"] == "pass"
    assert summary["usage"]["server_report_status"] == "estimated_usage"
    assert all(t["server_reported"] and t["engine_surfaced_usage"]
               and not t["surfaced_matches_server_reading"]
               and t["estimate_marked"]
               for t in summary["usage"]["turns"])
    assert summary["usage"]["final_turn_reported"]["total_tokens"] < 10_000
    assert summary["verdicts"]["usage_contract"] == "pass"


def _surface_usage(canary, monkeypatch, original_loader, only_first=False):
    """Witness: a regressed engine that copies the server's consumption sum
    onto the completion (the exact 2026-11-26 production breach) — the fake
    lane reports {inputTokens: 40, outputTokens: 8, totalTokens: 48}, so the
    injected split is that reported sum verbatim.

    ``only_first`` surfaces on the first TEXT completion (a tool-call
    completion carries no text and is not one of the turns the canary
    judges), reproducing a breach on turn 1 only.
    """
    state = {"surfaced": 0}

    def spy_loader(repo):
        module = original_loader(repo)
        client_mod = importlib.import_module(module.__name__ + ".parked.client")
        original = client_mod._completion

        def surfacing(result, model):
            completion = original(result, model)
            if not only_first or (result.get("text") and state["surfaced"] == 0):
                state["surfaced"] += 1
                completion.usage = __import__("types").SimpleNamespace(
                    prompt_tokens=40, completion_tokens=8, total_tokens=48)
            return completion

        client_mod._completion = surfacing
        return module

    monkeypatch.setattr(canary, "load_client_module", spy_loader)


def test_parked_surfaced_usage_fails_contract(canary, monkeypatch, tmp_path):
    """#102: an engine that surfaces the server's consumption sum on the
    completion (opening Core's anchor-contamination channel) FAILS — the
    surfaced buckets collide with the reported figures."""
    _surface_usage(canary, monkeypatch, canary.load_client_module)
    code, summary, _, _, _, _ = _run_parked(
        canary, monkeypatch, tmp_path, "parked_round")
    assert code == 1 and summary["overall"] == "fail"
    assert summary["usage"]["server_report_status"] == "surfaced_consumption_sum"
    assert summary["verdicts"]["usage_contract"] == "fail"


def test_parked_unmarked_usage_fails_provenance(canary, monkeypatch, tmp_path):
    """Round-1 review P2: usage whose values collide with NOTHING but lacks
    the contract builder's ``estimated`` marker did not come from the
    contract — the verdict must fail on provenance, not only on value
    equality (a transformed server sum passes equality, never the marker)."""
    original_loader = canary.load_client_module

    def spy_loader(repo):
        module = original_loader(repo)
        client_mod = importlib.import_module(module.__name__ + ".parked.client")
        original = client_mod._completion

        def unmarked(result, model):
            completion = original(result, model)
            if result.get("text"):
                completion.usage = __import__("types").SimpleNamespace(
                    prompt_tokens=12345, completion_tokens=678, total_tokens=13023)
            return completion

        client_mod._completion = unmarked
        return module

    monkeypatch.setattr(canary, "load_client_module", spy_loader)
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, "parked_round")
    assert code == 1 and summary["overall"] == "fail"
    turns = summary["usage"]["turns"]
    assert not any(t["surfaced_matches_server_reading"] for t in turns), \
        "the injected values must NOT collide: only the marker can catch this"
    assert all(not t["estimate_marked"] for t in turns)
    assert summary["usage"]["server_report_status"] == "usage_provenance_unmarked"
    assert summary["verdicts"]["usage_contract"] == "fail"


def test_parked_turn1_only_surfaced_fails_contract(canary, monkeypatch, tmp_path):
    """#102 boundary: surfacing on ONE turn is a breach even when the other
    turn behaves (no false PASS from averaging turns)."""
    _surface_usage(canary, monkeypatch, canary.load_client_module, only_first=True)
    code, summary, _, _, _, _ = _run_parked(
        canary, monkeypatch, tmp_path, "parked_usage_turn1_bad_turn2_rejected")
    assert code == 1 and summary["overall"] == "fail"
    turns = summary["usage"]["turns"]
    assert turns[0]["surfaced_matches_server_reading"] is True
    assert turns[1]["surfaced_matches_server_reading"] is False
    assert summary["usage"]["server_report_status"] == "surfaced_consumption_sum"
    assert summary["verdicts"]["usage_contract"] == "fail"


@pytest.mark.parametrize("scenario", (
    "parked_usage_malformed_missing_total",
    "parked_usage_malformed_string_input",
    "parked_usage_malformed_negative_input",
    "parked_usage_malformed_bool_input",
    "parked_usage_malformed_negative_thought",
    "parked_usage_malformed_scalar",
    "parked_usage_malformed_list",
))
def test_parked_malformed_usage_never_enters_the_estimate(
        canary, monkeypatch, tmp_path, scenario):
    """#102: malformed reports are ignored like every other shape — the
    engine never parses the breakdown, so no shape can leak onto
    completion.usage; the channel stays the adapter estimate."""
    code, summary, _, _, _, _ = _run_parked(canary, monkeypatch, tmp_path, scenario)
    assert code == 0 and summary["overall"] == "pass"
    turns = summary["usage"]["turns"]
    assert all(t["server_reported"] and t["engine_surfaced_usage"]
               and not t["surfaced_matches_server_reading"] for t in turns)
    assert summary["usage"]["server_report_status"] == "estimated_usage"
    assert summary["verdicts"]["usage_contract"] == "pass"


def test_parked_usage_verdict_decision_table(canary):
    def turn(
        reported: bool,
        surfaced: bool,
        collides: bool = False,
        marked: object = True,
        total: object = 1000,
        local: object = 100,
    ) -> dict[str, object]:
        return {"server_reported": reported, "engine_surfaced_usage": surfaced,
                "surfaced_matches_server_reading": collides, "estimate_marked": marked,
                "surfaced_total": total if surfaced else None,
                "local_estimate_tokens": local}
    # estimate present, server reported, no collision -> PASS
    assert canary._usage_verdict([turn(True, True)]) == ("estimated_usage", "pass")
    # surfaced bucket equal to a server reading -> FAIL (anchor contamination)
    assert canary._usage_verdict([turn(True, True, True)]) == ("surfaced_consumption_sum", "fail")
    # missing estimate channel -> contract regression FAIL
    assert canary._usage_verdict([turn(True, False)]) == ("usage_channel_missing", "fail")
    # usage NOT built by the contract builder (no estimated marker): values
    # may be plausible and collide with nothing — provenance still fails
    # (a transformed server sum passes equality checks but never the marker)
    assert canary._usage_verdict([turn(True, True)]) == ("estimated_usage", "pass")
    assert canary._usage_verdict([turn(True, True, marked=False)]) == ("usage_provenance_unmarked", "fail")
    # a TRUTHY non-boolean is not the contract's stamp (strict is True)
    assert canary._usage_verdict([turn(True, True, marked=1)]) == ("usage_provenance_unmarked", "fail")
    assert canary._usage_verdict(
        [turn(True, True), turn(True, True, marked=False)]) == ("usage_provenance_unmarked", "fail")
    # marked but ARBITRARY: a surfaced total below the transcript the canary
    # independently observed cannot come from pricing that transcript
    assert canary._usage_verdict(
        [turn(True, True, total=50, local=100)]) == ("estimate_below_observed_transcript", "fail")
    # round-3 review P2: the floor FAILS CLOSED on shape anomalies — None,
    # strings, NaN and bools must not silently pass as numeric totals
    assert canary._usage_verdict(
        [turn(True, True, total=None)]) == ("surfaced_total_not_numeric", "fail")
    assert canary._usage_verdict(
        [turn(True, True, total="50")]) == ("surfaced_total_not_numeric", "fail")
    assert canary._usage_verdict(
        [turn(True, True, total=float("nan"))]) == ("surfaced_total_not_numeric", "fail")
    assert canary._usage_verdict(
        [turn(True, True, total=True)]) == ("surfaced_total_not_numeric", "fail")
    assert canary._usage_verdict(
        [turn(True, True, total=1000, local="100")]) == ("surfaced_total_not_numeric", "fail")
    # server never reported: estimate verified, contamination unexercised
    assert canary._usage_verdict([turn(False, True)]) == ("estimated_no_server_report", "pass")
    # degenerate run with no judged turns -> FAIL
    assert canary._usage_verdict([]) == ("no_judged_turns", "fail")
    # any-turn breach poisons the whole run regardless of the other turn
    assert canary._usage_verdict(
        [turn(True, True, True), turn(True, True)]) == ("surfaced_consumption_sum", "fail")
    assert canary._usage_verdict(
        [turn(True, True), turn(True, True, True)]) == ("surfaced_consumption_sum", "fail")


def test_parked_cancel_verdict_distinguishes_race_from_failure(canary):
    base = {"prompt_issued": True, "raced_completion": False,
            "thread_alive": False, "session_cancel_sent": True,
            "thread_outcome": "CancelledError"}
    assert canary._cancel_verdict(base) == "pass"
    raced = dict(base, raced_completion=True, session_cancel_sent=False,
                 thread_outcome="returned")
    assert canary._cancel_verdict(raced) == "inconclusive"
    assert canary._cancel_verdict(dict(base, thread_outcome="returned")) == "fail"
    assert canary._cancel_verdict(dict(base, thread_alive=True)) == "fail"
    assert canary._cancel_verdict(dict(base, prompt_issued=False)) == "inconclusive"


def test_parked_timeout_bounds_run_and_reaps_child(canary, monkeypatch, tmp_path):
    code, summary, _, _, _, pid_path = _run_parked(
        canary, monkeypatch, tmp_path, "parked_hang", extra_argv=["--timeout", "3"])
    assert code == 1 and summary["overall"] == "fail"
    assert "CanaryTimeout" in (summary["error"] or "")
    assert summary["verdicts"]["normal_teardown"] == "pass"
    _assert_pid_dead(pid_path)


def test_parked_teardown_verdict_distinguishes_fail_from_inconclusive(canary):
    assert canary._teardown_verdict([True, True]) == "pass"
    assert canary._teardown_verdict([True, False]) == "fail"
    assert canary._teardown_verdict([]) == "inconclusive"
