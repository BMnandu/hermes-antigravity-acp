"""Every provider-tree spawn site must carry the process-group seam.

Class: descendant processes escaping teardown recurred across engines and
layers — issue #23 needed P1 rework rounds to sweep the owned process group,
issue #25 pinned the detached/setsid boundary, and #94 shipped because the
Parked engine's `acp_connection` Popen had no `start_new_session`, so
`process_teardown` could not verify session leadership or sweep wrapper
descendants. The gate pins the invariant at every `subprocess.Popen` call in
the public provider tree: the innermost enclosing function must pass
`start_new_session` (POSIX session/process group for teardown), and no site
may pin it to a constant False. Foreground exceptions must be listed with a
reason and are checked for staleness.

The deeper fix (one shared spawn seam for both engines, mirroring
parked/usage_contract.py) remains open; this gate makes a NEW unseamed spawn
site impossible while that refactor waits for its native-OS lifecycle lanes.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER_ROOT = ROOT / "hermes-plugin" / "antigravity-acp"

# (relative path, function name) -> documented foreground exception.
# Each entry must still contain a spawn site (staleness guard below).
FOREGROUND_EXCEPTIONS = {
    # login.run_login: interactive foreground login flow. The child is
    # bounded by the login timeout and terminate()/kill() + wait() run in a
    # finally block; it never outlives this process' login call.
    ("hermes-plugin/antigravity-acp/login.py", "run_login"),
}

_FALSE_PIN = re.compile(r"""start_new_session["']?\s*[:=]\s*(False|0)\b""")


def _is_popen(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "Popen":
        return isinstance(func.value, ast.Name) and func.value.id == "subprocess"
    return isinstance(func, ast.Name) and func.id == "Popen"


def _spawn_sites(path: Path) -> list[tuple[str, ast.Call]]:
    """Return (owner function name or '<module>', Popen node) per spawn site."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    popens = [node for node in ast.walk(tree) if _is_popen(node)]
    sites: list[tuple[str, ast.Call]] = []
    for popen in popens:
        enclosing = [
            func
            for func in functions
            if func.lineno <= popen.lineno <= (func.end_lineno or func.lineno)
        ]
        if not enclosing:
            sites.append(("<module>", popen))
            continue
        owner = min(enclosing, key=lambda func: (func.end_lineno or func.lineno) - func.lineno)
        segment = ast.get_source_segment(source, owner) or ""
        if "start_new_session" not in segment:
            sites.append((owner.name, popen))
            continue
        if _FALSE_PIN.search(segment):
            sites.append((owner.name, popen))
    return sites


def _provider_files() -> list[Path]:
    return sorted(
        path
        for path in PROVIDER_ROOT.rglob("*.py")
        if "__pycache__" not in path.parts
    )


def test_every_provider_spawn_site_carries_the_process_group_seam():
    violations: list[str] = []
    matched_exceptions: set[tuple[str, str]] = set()
    for path in _provider_files():
        relative = path.relative_to(ROOT).as_posix()
        for owner, popen in _spawn_sites(path):
            key = (relative, owner)
            if key in FOREGROUND_EXCEPTIONS:
                matched_exceptions.add(key)
                continue
            violations.append(f"{relative}:{popen.lineno} in {owner}()")
    assert violations == [], (
        "subprocess.Popen sites in the public provider tree must live in a "
        "function that passes start_new_session (POSIX process group so "
        "process_teardown can sweep the whole tree); if this is a bounded "
        "foreground flow, add it to FOREGROUND_EXCEPTIONS with a reason: "
        + "; ".join(violations)
    )
    stale = set(FOREGROUND_EXCEPTIONS) - matched_exceptions
    assert not stale, f"stale FOREGROUND_EXCEPTIONS entries (no spawn site left): {sorted(stale)}"


def test_gate_would_have_caught_the_parked_engine_regression_shape():
    # Negative witness: a spawn function without the seam is a violation.
    sample = Path(__file__).parent / "_spawn_gate_negative_sample.py"
    sample.write_text(
        "import subprocess\n\n\n"
        "def _start_without_seam(argv):\n"
        "    return subprocess.Popen(argv, stdout=subprocess.PIPE)\n",
        encoding="utf-8",
    )
    try:
        assert _spawn_sites(sample) and _spawn_sites(sample)[0][0] == "_start_without_seam"
    finally:
        sample.unlink(missing_ok=True)


def test_false_pinned_seam_is_a_violation():
    sample = Path(__file__).parent / "_spawn_gate_false_pin_sample.py"
    sample.write_text(
        "import subprocess\n\n\n"
        "def _start(argv):\n"
        "    kwargs = {\"start_new_session\": False}\n"
        "    return subprocess.Popen(argv, **kwargs)\n",
        encoding="utf-8",
    )
    try:
        assert _spawn_sites(sample) and _spawn_sites(sample)[0][0] == "_start"
    finally:
        sample.unlink(missing_ok=True)
