"""GitHub Actions runner context never expands in job-level or top-level `env:`.

Class: hit twice in the same month — e70f23a set HERMES_HOME/USERPROFILE/HOME
from `${{ runner.temp }}` in a job-level env block, and f7d560a set
ACP_PREFIX/ACP_BIN the same way. GitHub evaluates runner context only in
step-level expressions, so the values arrive at the shell as the literal
string `${{ runner.temp }}...`. The fix is always step-level `env:` or the
`$RUNNER_TEMP` environment variable inside `run:`.

Text-asserted in the same dependency-free style as test_ci_tier_contract.py.
"""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"


def _job_level_env_violations(text: str) -> list[str]:
    """Return 'line N: KEY' for runner-context expressions in env blocks
    that live at the workflow top level (indent 0) or job level (indent 4).

    Step-level env blocks (deeper indents) are legal and ignored.
    """
    violations: list[str] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped == "env:" and indent in (0, 4):
            block_index = index + 1
            while block_index < len(lines):
                block_line = lines[block_index]
                block_stripped = block_line.strip()
                if not block_stripped or block_stripped.startswith("#"):
                    block_index += 1
                    continue
                block_indent = len(block_line) - len(block_line.lstrip())
                if block_indent <= indent:
                    break
                if "${{" in block_line:
                    key = block_stripped.split(":", 1)[0]
                    violations.append(f"line {block_index + 1}: {key}")
                block_index += 1
            index = block_index
            continue
        index += 1
    return violations


def test_past_mistake_shape_is_caught():
    # The exact shape removed by e70f23a (job-level env from runner context).
    workflow = "\n".join([
        "jobs:",
        "  windows-install:",
        "    runs-on: windows-latest",
        "    env:",
        "      HERMES_HOME: ${{ runner.temp }}\\acp-hermes",
        "      USERPROFILE: ${{ runner.temp }}\\acp-user",
        "    steps:",
        "      - run: echo ok",
        "        env:",
        "          STEP_OK: ${{ runner.temp }}\\fine",
    ])
    assert _job_level_env_violations(workflow) == [
        "line 5: HERMES_HOME",
        "line 6: USERPROFILE",
    ]


def test_top_level_env_shape_is_caught():
    workflow = "\n".join([
        "name: demo",
        "on: push",
        "env:",
        "  ACP_BIN: ${{ runner.temp }}/acp-bin",
        "jobs:",
        "  build:",
        "    runs-on: ubuntu-latest",
    ])
    assert _job_level_env_violations(workflow) == ["line 4: ACP_BIN"]


def test_clean_workflow_shape_passes():
    workflow = "\n".join([
        "jobs:",
        "  build:",
        "    env:",
        "      STATIC_VALUE: /tmp/acp",
        "    steps:",
        "      - env:",
        "          CTX_OK: ${{ runner.temp }}/x",
        "        run: echo \"$RUNNER_TEMP\"",
    ])
    assert _job_level_env_violations(workflow) == []


@pytest.mark.parametrize("workflow_path", sorted(WORKFLOW_DIR.glob("*.yml")))
def test_shipped_workflows_have_no_runner_context_in_job_env(workflow_path: Path):
    violations = _job_level_env_violations(workflow_path.read_text(encoding="utf-8"))
    assert violations == [], (
        f"{workflow_path.relative_to(ROOT)}: runner context (`${{{{ ... }}}}`) "
        "never expands in job-level or top-level env; move it to step-level "
        "env or use $RUNNER_TEMP inside run blocks"
    )
