"""Exercise the public action boundary with malformed receipts and hostile filenames."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASH = "bash"
if sys.platform == "win32":
    git = shutil.which("git")
    git_bash = Path(git).resolve().parents[1] / "bin/bash.exe" if git else None
    BASH = os.environ.get("GIT_BASH") or (str(git_bash) if git_bash and git_bash.is_file() else BASH)
DOC = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
DIGEST = "a" * 64
MIB = 1024 * 1024
OUTPUTS = set(DOC["outputs"])
CLEAN = f"passed=true\nfailure_count=0\nverdict=PASS\nreport_sha256={DIGEST}\n"
SIM = {"sim_check_sha256": DIGEST, "error_count": 0, "passed": True, "findings": []}
CURATE = {
    "curation_sha256": DIGEST,
    "present": True,
    "coverage": {"status": "complete"},
    "verdict": "PASS",
    "quarantine_episode_indices": [],
}
CHUNK = {
    "chunk_audit_sha256": DIGEST,
    "present": True,
    "coverage": {"status": "complete"},
    "passed": True,
    "boundary_spike_count": 0,
    "boundary_spikes": [],
    "stall_count": 0,
    "stale_repeat_runs": 0,
    "escalation_detected": False,
    "integrity_issue_count": 0,
}


def runner_env(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "WF_"))}
    env.update(
        GITHUB_OUTPUT=str(tmp_path / "outputs"),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary"),
        GITHUB_ACTION_PATH=str(ROOT),
        WF_GH_SUMMARY="true",
    )
    return env


def read_outputs(tmp_path):
    """Read the runner file grammar without universal-newline translation."""
    lines = iter((tmp_path / "outputs").read_bytes().decode().split("\n"))
    fields = {}
    for line in lines:
        if not line:
            continue
        key, sep, value = line.partition("=")
        if not sep:
            key, sep, end = line.partition("<<")
            assert sep and end
            body = []
            for item in lines:
                if item == end:
                    break
                body.append(item)
            else:
                pytest.fail("unterminated multiline output")
            value = "\n".join(body)
        assert key not in fields
        fields[key] = value
    assert set(fields) == OUTPUTS
    return fields


def publish(tmp_path, command, payload, rc=0, *, details=None, **env):
    path = tmp_path / "receipt"
    path.write_bytes(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    args = [sys.executable, "-I", "-X", "utf8", str(ROOT / "report.py"), command, str(rc), str(path)]
    if details is not None:
        (tmp_path / "details").write_bytes(details)
        args.append(str(tmp_path / "details"))
    proc = subprocess.run(
        args,
        env={**runner_env(tmp_path), "WF_FAIL_ON": "none", **env},
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=10,
    )
    assert "Traceback" not in proc.stderr
    return proc


def assert_error(tmp_path, proc, code=0):
    fields = read_outputs(tmp_path)
    assert proc.returncode == (code or 2), proc.stdout
    assert fields["exit_code"] == str(code)
    assert fields["verdict"] == "FAIL_CLI_ERROR"
    assert fields["outcome"] == "error" and fields["passed"] == "false"
    for field in OUTPUTS - {"passed", "failure_count", "verdict", "exit_code", "outcome"}:
        assert not fields[field]


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b'{"passed":',
        b"null",
        b"[]",
        b'{"passed":true}{}',
        b"[" * 5000 + b"]" * 5000,
        json.dumps(SIM).replace('"passed": true', '"passed": false,"passed": true').encode(),
        json.dumps(SIM).replace("[]", '[],"field":NaN').encode(),
        json.dumps(SIM).replace("[]", '[],"field":1e999').encode(),
        *({**SIM, "error_count": value} for value in (False, -1, "0", 0.1, None, [])),
        *(
            {**SIM, "findings": value}
            for value in (None, {}, [None], [{"severity": "ERROR", "code": "SR01"}])
        ),
        {**SIM, "verdict": "FAIL"},
        {**SIM, "passed": 1},
        {**SIM, "sim_check_sha256": None},
    ],
)
def test_malformed_json_never_passes(tmp_path, payload):
    assert_error(tmp_path, publish(tmp_path, "sim-check", payload))


@pytest.mark.parametrize(("start", "end"), [(b"[", b"]"), (b'{"nested":', b"}")])
def test_nesting_limit_applies_to_unused_fields_in_otherwise_valid_receipt(tmp_path, start, end):
    raw = json.dumps(SIM).encode()[:-1] + b',"extra":' + start * 1000 + b"0" + end * 1000 + b"}"
    proc = publish(tmp_path, "sim-check", raw)
    assert_error(tmp_path, proc)
    assert "nested too deeply" in proc.stdout


def test_depth_check_ignores_brackets_and_escaped_quotes_in_strings(tmp_path):
    data = {**SIM, "description": ('\\" [ { " \\\\ ' * 1000) + "[" * 2000}
    assert publish(tmp_path, "sim-check", data).returncode == 0
    assert read_outputs(tmp_path)["outcome"] == "pass"


@pytest.mark.parametrize("depth", [64, 65])
def test_depth_limit_across_blocks_and_escaped_strings(tmp_path, depth):
    # Keep the outer object and arrays open while a long string spans blocks.
    prefix = json.dumps(SIM).encode()[:-1] + b',"extra":' + b"[" * 62
    value = json.dumps('a' * 65536 + '\\"' + '[' * 65536 + '\\').encode()
    extra = depth - 63
    raw = prefix + value + b"," + b"[" * extra + b"0" + b"]" * (extra + 62) + b"}"
    proc = publish(tmp_path, "sim-check", raw)
    if depth == 64:
        assert proc.returncode == 0 and read_outputs(tmp_path)["outcome"] == "pass"
    else:
        assert_error(tmp_path, proc)
        assert "nested too deeply" in proc.stdout


@pytest.mark.parametrize("tail", [b"\\", rb'\"', rb'\q"}'])
def test_malformed_strings_are_json_errors(tmp_path, tail):
    raw = json.dumps(SIM).encode()[:-1] + b',"extra":"' + b"[" * 70000 + tail
    proc = publish(tmp_path, "sim-check", raw)
    assert_error(tmp_path, proc)
    assert "Invalid JSON" in proc.stdout


def test_oversize_json_fails_before_parsing(tmp_path):
    path = tmp_path / "huge"
    with path.open("wb") as stream:
        stream.truncate(128 * MIB + 1)
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(ROOT / "report.py"), "sim-check", "0", str(path)],
        env={**runner_env(tmp_path), "WF_FAIL_ON": "none"},
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=10,
    )
    assert_error(tmp_path, proc)
    assert "exceeds" in proc.stdout


@pytest.mark.parametrize("excess", [0, 1])
def test_cli_fields_use_original_byte_count_including_crlf(tmp_path, excess):
    prefix = CLEAN.replace("\n", "\r\n").encode() + b"extra="
    room = MIB - len(prefix) - 2 + excess
    payload = prefix + "😀".encode() * (room // 4) + b"x" * (room % 4) + b"\r\n"
    proc = publish(tmp_path, "audit", payload)
    if excess:
        assert_error(tmp_path, proc)
    else:
        assert proc.returncode == 0 and read_outputs(tmp_path)["outcome"] == "pass"


@pytest.mark.parametrize("excess", [0, 1])
@pytest.mark.parametrize("include_details", [True, False])
def test_summary_budget_accounts_for_utf8_html_and_existing_content(tmp_path, excess, include_details):
    summary = tmp_path / "summary"
    assert publish(tmp_path, "sim-check", SIM).returncode == 0
    body = summary.read_bytes()
    (tmp_path / "outputs").unlink()
    details = "測😀<&".encode() if include_details else None
    block = "<pre>測😀&lt;&amp;</pre>\n\n".encode() if include_details else b""
    room = MIB - len(body) - len(block) + excess
    prefix = "測".encode() * (room // 3) + b" " * (room % 3)
    summary.write_bytes(prefix)
    proc = publish(tmp_path, "sim-check", SIM, details=details)
    assert proc.returncode == 0 and read_outputs(tmp_path)["outcome"] == "pass"
    if excess:
        assert summary.read_bytes() == prefix + (body if include_details else b"")
        assert "::warning::" in proc.stdout
    else:
        assert summary.read_bytes() == prefix + body + block
        assert summary.stat().st_size == MIB and "::warning::" not in proc.stdout


def test_summary_neutralizes_terminal_sequences_bidi_and_corrupt_utf8(tmp_path):
    bidi = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    details = (
        "測\tعربي\r\n\x1b[31mFAIL\x1b[0m \x1b]8;;hidden-url\x07link\x1b]8;;\x1b\\"
        "\x00\x08\x0b\r\x7f\u009b32m" + bidi + "</pre><img>"
    ).encode() + b"\xff\xe3\x81"
    proc = publish(tmp_path, "audit", CLEAN.encode(), details=details)
    assert proc.returncode == 0
    summary = (tmp_path / "summary").read_bytes().decode()
    assert "測\tعربي\nFAIL link" in summary and "hidden-url" not in summary
    assert "&lt;/pre&gt;&lt;img&gt;\ufffd" in summary
    assert all(c not in summary for c in bidi + "\x00\x08\x0b\r\x1b\x7f\u009b")
    assert read_outputs(tmp_path)["report_sha256"] == DIGEST


def test_oversize_ansi_summary_does_not_publish_a_cleaned_partial_prefix(tmp_path):
    details = b"PARTIAL" + b"\x1b[31m" * 250000 + b"END"
    proc = publish(tmp_path, "audit", CLEAN.encode(), details=details)
    assert proc.returncode == 0 and "::warning::" in proc.stdout
    raw = (tmp_path / "summary").read_bytes()
    assert b"PARTIAL" not in raw and b"<pre>" not in raw and DIGEST.encode() in raw


@pytest.mark.parametrize(
    ("command", "data", "rc"),
    [
        ("curate", {**CURATE, "coverage": {"status": None}}, 1),
        ("curate", {**CURATE, "coverage": {"status": "unknown"}}, 0),
        ("curate", {**CURATE, "quarantine_episode_indices": [5]}, 0),
        ("curate", {**CURATE, "verdict": "FAIL", "quarantine_episode_indices": "123"}, 1),
        ("curate", {**CURATE, "verdict": "FAIL", "quarantine_episode_indices": [True]}, 1),
        ("curate", {**CURATE, "verdict": "REVIEW", "quarantine_episode_indices": None}, 0),
        ("chunk-audit", {**CHUNK, "escalation_detected": "0"}, 0),
        ("chunk-audit", {**CHUNK, "stall_count": -1, "stale_repeat_runs": 1}, 0),
        ("chunk-audit", {**CHUNK, "boundary_spike_count": 1}, 0),
        ("chunk-audit", {**CHUNK, "integrity_issue_count": True}, 0),
        ("chunk-audit", {**CHUNK, "passed": False, "stall_count": 1, "boundary_spikes": {}}, 1),
        ("sim-check", {**SIM, "passed": False, "error_count": -1}, 1),
        ("sim-check", {**SIM, "passed": False, "error_count": 1, "findings": [None]}, 1),
    ],
)
def test_advisory_never_masks_inconsistent_json(tmp_path, command, data, rc):
    assert_error(tmp_path, publish(tmp_path, command, data, rc), rc)


@pytest.mark.parametrize(
    ("command", "data", "rc", "outcome", "count"),
    [
        ("sim-check", SIM, 0, "pass", "0"),
        ("curate", CURATE, 0, "pass", "0"),
        ("curate", {**CURATE, "verdict": "REVIEW"}, 0, "review", "0"),
        (
            "curate",
            {**CURATE, "verdict": "INCOMPLETE", "coverage": {"status": "partial"}},
            1,
            "incomplete",
            "1",
        ),
        ("curate", {**CURATE, "verdict": "FAIL", "quarantine_episode_indices": [0, 3]}, 1, "finding", "2"),
        ("chunk-audit", CHUNK, 0, "pass", "0"),
        ("chunk-audit", {**CHUNK, "passed": False, "stall_count": 1}, 1, "finding", "1"),
    ],
)
def test_valid_json_advisory(tmp_path, command, data, rc, outcome, count):
    proc = publish(tmp_path, command, data, rc)
    assert proc.returncode == 0, proc.stdout
    fields = read_outputs(tmp_path)
    assert (fields["outcome"], fields["failure_count"], fields["exit_code"]) == (outcome, count, str(rc))
    assert fields["report_sha256"] == DIGEST


@pytest.mark.parametrize(
    "data",
    [
        "passed=false\n" + CLEAN,
        CLEAN + "verdict=FAIL\n",
        CLEAN + "bad-line\n",
        CLEAN + "report_path=bad\x00name\n",
        CLEAN.replace("PASS", "FAIL"),
        CLEAN.replace("PASS", "NOT_A_VERDICT"),
        CLEAN.replace("=0", "=1"),
        CLEAN.replace("true", "false"),
        CLEAN.replace("=0", "=" + "9" * 20000),
        CLEAN.replace("\n", "\r"),
        CLEAN.replace("passed", "invalid"),
    ],
)
def test_invalid_kv_receipts(tmp_path, data):
    assert_error(tmp_path, publish(tmp_path, "audit", data.encode()))


def test_untrusted_fields_are_not_annotations_or_contract_evidence(tmp_path):
    body = CLEAN.replace("true", "false").replace("PASS", "FAIL").replace("=0", "=1")
    body += "baseline_input_status=PASS\ncandidate_input_status=PASS\ninput_contract_sha256=" + DIGEST
    body += "\nguidance=::error::INJECT|<img>\n"
    proc = publish(tmp_path, "audit", body.replace("\n", "\r\n").encode())
    fields = read_outputs(tmp_path)
    assert proc.returncode == 0 and fields["outcome"] == "finding"
    assert (
        fields["candidate_input_status"]
        == fields["baseline_input_status"]
        == fields["input_contract_sha256"]
        == ""
    )
    assert "INJECT" not in proc.stdout


def test_multiline_output_is_lossless_and_cannot_add_fields(tmp_path):
    value = "-場所 | <x>\nEOF\nWF_END_0\npassed=false\nx<<Z\r\nZ\n"
    proc = publish(tmp_path, "sim-check", SIM, WF_JSON=value)
    fields = read_outputs(tmp_path)
    assert proc.returncode == 0 and fields["json_path"] == value and fields["passed"] == "true"
    assert "<x>" not in (tmp_path / "summary").read_text(encoding="utf-8")


def test_summary_size_and_annotations_are_bounded(tmp_path):
    items = [{"severity": "ERROR", "code": f"SR{i:06}", "detail": "| <br>\n::error::"} for i in range(18000)]
    prefix = "測".encode() * ((1024 * 1024 - 256) // 3)
    (tmp_path / "summary").write_bytes(prefix)
    proc = publish(
        tmp_path, "sim-check", {**SIM, "error_count": len(items), "passed": False, "findings": items}, 1
    )
    raw = (tmp_path / "summary").read_bytes()
    assert proc.returncode == 0 and read_outputs(tmp_path)["failure_count"] == str(len(items))
    assert raw.startswith(prefix) and len(raw) <= 1024 * 1024
    assert "<br>" not in raw.decode() and len(proc.stdout.encode()) < 2048


def test_output_write_failure_is_clean_and_blocking(tmp_path):
    proc = publish(tmp_path, "sim-check", SIM, GITHUB_OUTPUT=str(tmp_path))
    assert proc.returncode == 2 and "GITHUB_OUTPUT" in proc.stderr


def test_invalid_command_does_not_reach_log_or_summary(tmp_path):
    proc = publish(tmp_path, "bad\n::error::INJECT", CLEAN.encode())
    assert_error(tmp_path, proc)
    assert "INJECT" not in proc.stdout + proc.stderr + (tmp_path / "summary").read_text(encoding="utf-8")


def run_step(tmp_path, *, stub, inputs, install=False, shell=BASH, extra_env=None):
    step = DOC["runs"]["steps"][1 if install else 2]
    values = {key: spec.get("default", "") for key, spec in DOC["inputs"].items()}
    values.update(inputs)
    env = runner_env(tmp_path)
    for key, expr in step["env"].items():
        if expr.startswith("${{ inputs."):
            env[key] = values[expr.removeprefix("${{ inputs.").removesuffix(" }}")]
        else:
            assert expr == "${{ github.action_path }}"
            env[key] = str(ROOT)
    scratch = tmp_path / "runner tmp 音"
    scratch.mkdir(exist_ok=True)
    env.update(TMPDIR=scratch.as_posix(), SHA=DIGEST)
    env.update(extra_env or {})
    script = tmp_path / "step.sh"
    script.write_text(stub + "\n" + step["run"], encoding="utf-8", newline="\n")
    proc = subprocess.run(
        [shell, "--noprofile", "--norc", "step.sh"],
        cwd=tmp_path,
        env=env,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="strict",
        timeout=20,
    )
    assert not list(scratch.iterdir())
    return proc


AUDIT = r"""
wflux() {
  printf '%s\0' "$@" > argv
  printf '%s\n' '::warning::untrusted diagnostic' >&2
  printf '%s\n' passed=true verdict=PASS failure_count=0 "report_sha256=$SHA" > "$GITHUB_OUTPUT"
  if [[ -n "$WF_JSON" ]]; then
    printf 'json_path=%s\n' "${WF_JSON//$'\n'/ }" >> "$GITHUB_OUTPUT"
  fi
  if [[ -n "$GITHUB_STEP_SUMMARY" ]]; then
    printf '%s\n' '| A | B |' '| x | </pre><img src=x> |' '## injected' >> "$GITHUB_STEP_SUMMARY"
  fi
}
"""


def test_runner_isolates_command_files_and_preserves_paths(tmp_path):
    # Windows forbids newlines and wildcards in filesystem names. The runner
    # file grammar is tested on every platform independent of the filesystem.
    path = "-レポート [a]/file.json" if os.name == "nt" else "-レポート *\n/EOF\npassed=false\nfile.json"
    candidate = "-候補 * $(touch owned) ? [x].jsonl"
    opts = {"candidate": candidate, "json-path": path, "policy-file": "--policy-name"}
    proc = run_step(tmp_path, stub=AUDIT, inputs=opts)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    argv = (tmp_path / "argv").read_bytes().decode().split("\0")
    assert argv[:2] == ["audit", "./" + candidate]
    assert "--json=" + path in argv and "--policy=--policy-name" in argv
    assert (tmp_path / Path(path).parent).is_dir() and not (tmp_path / "owned").exists()
    fields = read_outputs(tmp_path)
    assert fields["json_path"] == path and fields["passed"] == "true"
    summary = (tmp_path / "summary").read_text(encoding="utf-8")
    assert "<img" not in summary and "&lt;img" in summary and DIGEST in summary
    assert "::stop-commands::" in proc.stdout and "::warning::untrusted diagnostic" in proc.stdout
    token = proc.stdout.split("::stop-commands::")[1].splitlines()[0]
    assert len(token) >= 32 and proc.stdout.index(f"::{token}::") > proc.stdout.index("untrusted diagnostic")


def test_runner_disables_cli_summary_but_keeps_outputs(tmp_path):
    proc = run_step(tmp_path, stub=AUDIT, inputs={"candidate": "a", "github-summary": "false"})
    assert proc.returncode == 0 and read_outputs(tmp_path)["passed"] == "true"
    assert not (tmp_path / "summary").exists()


@pytest.mark.parametrize("mode", ["missing", "unwritable", "preflight"])
def test_required_runner_output_is_blocking_without_echoing_the_path(tmp_path, mode):
    name = "private-directory"
    (tmp_path / name).mkdir()
    stub = ("unset GITHUB_OUTPUT\n" if mode == "missing" else "") + AUDIT
    proc = run_step(
        tmp_path,
        stub=stub,
        inputs={"candidate": "" if mode == "preflight" else "a", "fail-on": "none"},
        extra_env={"GITHUB_OUTPUT": str(tmp_path / name)},
    )
    assert proc.returncode == 2 and "GITHUB_OUTPUT" in proc.stderr
    assert name not in proc.stdout + proc.stderr and "Traceback" not in proc.stderr
    assert not (tmp_path / "summary").exists()


@pytest.mark.parametrize(
    ("enabled", "missing", "rc"), [("false", False, 0), ("true", True, 0), ("true", False, 2)]
)
def test_optional_summary_destination_preserves_outputs(tmp_path, enabled, missing, rc):
    stub = ("unset GITHUB_STEP_SUMMARY\n" if missing else "") + AUDIT
    proc = run_step(
        tmp_path,
        stub=stub,
        inputs={"candidate": "a", "github-summary": enabled},
        extra_env={"GITHUB_STEP_SUMMARY": str(tmp_path / "nonexistent" / "summary")},
    )
    assert proc.returncode == rc and "Traceback" not in proc.stderr
    assert ("GITHUB_STEP_SUMMARY" in proc.stdout + proc.stderr) == (enabled == "true")
    assert read_outputs(tmp_path)["verdict"] == "PASS"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX named pipe")
@pytest.mark.parametrize("field", ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"])
def test_runner_fifo_fails_without_waiting_for_reader(tmp_path, field):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    proc = publish(tmp_path, "sim-check", SIM, **{field: str(pipe)})
    assert proc.returncode == 2 and field in proc.stderr


def test_diagnostic_stream_is_bounded_and_drained_without_changing_status(tmp_path):
    stub = r"""
wflux() {
  python -I -c 'import sys
sys.stdout.buffer.write(b"\x1b[31mLOG\x1b[0m\xff\xe3\x81\n")
sys.stdout.flush()
sys.stderr.buffer.write(b"bad\xe2\x80\xae\x07\x00err\xff\n" + b"\x1b[0m" * 600000)'
  printf '%s\n' passed=false verdict=FAIL failure_count=1 "report_sha256=$SHA" > "$GITHUB_OUTPUT"
  return 2
}
"""
    proc = run_step(tmp_path, stub=stub, inputs={"candidate": "a"})
    assert proc.returncode == 2 and read_outputs(tmp_path)["outcome"] == "finding"
    assert "LOG\ufffd" in proc.stdout and "err\ufffd" in proc.stdout and "truncated" in proc.stdout
    assert all(c not in proc.stdout for c in "\x1b\x07\x00\u202e") and len(proc.stdout.encode()) < 1024
    assert not proc.stderr


def test_filter_failure_cannot_turn_into_an_advisory_finding(tmp_path):
    shutil.copyfile(ROOT / "lineage.sh", tmp_path / "lineage.sh")
    (tmp_path / "report.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
    proc = run_step(
        tmp_path,
        stub=AUDIT,
        inputs={"candidate": "a", "fail-on": "none"},
        extra_env={"GITHUB_ACTION_PATH": str(tmp_path)},
    )
    assert proc.returncode == 2 and "diagnostics" in proc.stderr
    assert read_outputs(tmp_path)["outcome"] == "error"


@pytest.mark.parametrize(
    ("rc", "payload", "outcome"),
    [
        (0, "truncated", "error"),
        (1, "truncated", "error"),
        (1, "corrupt", "error"),
        (1, "finding", "finding"),
        (2, "corrupt", "error"),
        (7, "truncated", "error"),
        (137, "finding", "error"),
    ],
)
def test_json_stdout_and_stderr_are_separate_under_advisory(tmp_path, rc, payload, outcome):
    finding = {**SIM, "passed": False, "error_count": 1, "findings": [{"severity": "ERROR", "code": "SR1"}]}
    stub = r"""
wflux() {
  printf 'diagnostic\377\342\202' >&2
  case "$KIND" in
    truncated) printf '{"untrusted":"\343\201' ;;
    corrupt) printf '%s\377' "$PAYLOAD" ;;
    finding) printf '%s' "$PAYLOAD" ;;
  esac
  return "$RC"
}
"""
    proc = run_step(
        tmp_path,
        stub=stub,
        inputs={"mode": "sim-check", "candidate": "config", "fail-on": "none"},
        extra_env={"RC": str(rc), "KIND": payload, "PAYLOAD": json.dumps(finding)},
    )
    assert "diagnostic\ufffd" in proc.stdout and "Traceback" not in proc.stderr
    if outcome == "error":
        assert_error(tmp_path, proc, rc)
    else:
        assert proc.returncode == 0
        fields = read_outputs(tmp_path)
        assert fields["outcome"] == "finding" and fields["exit_code"] == "1"


def test_concurrent_invocations_have_private_scratch_and_quoted_workspaces(tmp_path):
    quoted = "O'Brien 測" if os.name == "nt" else """O'Brien "測" $(touch owned)"""
    shared = tmp_path / ("runner " + quoted)
    shared.mkdir()
    stub = r"""
unset TMPDIR
wflux() {
  test "$2" = "$GITHUB_WORKSPACE/input data" || return 99
  dir=$(dirname "$GITHUB_OUTPUT")
  test "$dir" = "$(dirname "$GITHUB_STEP_SUMMARY")" || return 98
  test "$(dirname "$dir")" = "$(cd -P -- "$RUNNER_TEMP" && pwd -P)" || return 97
  printf '%s' "$dir" > location
  printf '%s\n' passed=true verdict=PASS failure_count=0 "report_sha256=$SHA" > "$GITHUB_OUTPUT"
  printf 'details %s\n' "$SHA" > "$GITHUB_STEP_SUMMARY"
}
"""

    def invoke(letter: str) -> str:
        workspace = tmp_path / (letter + " " + quoted)
        workspace.mkdir()
        proc = run_step(
            workspace,
            stub=stub,
            inputs={"candidate": workspace.as_posix() + "/input data"},
            extra_env={
                "RUNNER_TEMP": shared.as_posix(),
                "GITHUB_WORKSPACE": workspace.as_posix(),
                "SHA": letter * 64,
            },
        )
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        assert read_outputs(workspace)["report_sha256"] == letter * 64
        assert "details " + letter * 64 in (workspace / "summary").read_text(encoding="utf-8")
        assert not (workspace / "owned").exists()
        return (workspace / "location").read_text(encoding="utf-8")

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(invoke, ("a", "b"))
    assert first != second and not list(shared.iterdir())


def test_large_cli_summary_keeps_validated_result(tmp_path):
    stub = AUDIT.replace(
        "wflux() {",
        """wflux() {
  python -I -X utf8 -c 'print("測"*400000)' > "$GITHUB_STEP_SUMMARY"
""",
    )
    proc = run_step(tmp_path, stub=stub, inputs={"candidate": "a"})
    assert proc.returncode == 0 and read_outputs(tmp_path)["passed"] == "true"
    raw = (tmp_path / "summary").read_bytes()
    assert DIGEST in raw.decode() and len(raw) <= 1024 * 1024 and "::warning::" in proc.stdout


@pytest.mark.parametrize("rc", [1, 2, 7, 127, 137])
def test_runner_preserves_execution_failure_and_cleans_up(tmp_path, rc):
    stub = 'wflux() { printf "truncated" > "$GITHUB_OUTPUT"; return ' + str(rc) + "; }"
    proc = run_step(tmp_path, stub=stub, inputs={"candidate": "a", "fail-on": "none"})
    assert_error(tmp_path, proc, rc)


def test_json_command_has_no_direct_access_to_runner_files(tmp_path):
    stub = """wflux() {
      test -z "$GITHUB_OUTPUT$GITHUB_STEP_SUMMARY" || return 99
      printf '%s\\n' "$PAYLOAD"
    }"""
    proc = run_step(
        tmp_path,
        stub=stub,
        inputs={"mode": "sim-check", "candidate": "-x"},
        extra_env={"PAYLOAD": json.dumps(SIM)},
    )
    assert proc.returncode == 0 and read_outputs(tmp_path)["outcome"] == "pass"


@pytest.mark.parametrize(
    "opts",
    [
        {"mode": "unknown\n::warning::INJECT"},
        {"mode": "gate", "candidate": "abc\n::warning::INJECT"},
        {"mode": "diff", "candidate": "a", "baseline": "b", "input-contract": "bad\nfile"},
        {"mode": "audit", "candidate": "a", "github-summary": "nope"},
        {"mode": "lineage", "candidate": "a", "lineage-sha256": "A" * 64, "lineage-evidence": "b"},
    ],
)
def test_preflight_errors_do_not_echo_inputs_or_run_cli(tmp_path, opts):
    proc = run_step(tmp_path, stub="wflux() { echo CALLED; }", inputs=opts)
    assert proc.returncode == 2
    assert "INJECT" not in proc.stdout + proc.stderr and "CALLED" not in proc.stdout
    assert read_outputs(tmp_path)["outcome"] == "error"


@pytest.mark.parametrize("fallback", [False, True])
def test_action_path_is_literal_even_on_macos_shell(tmp_path, fallback):
    action = tmp_path / "action $(touch owned) [a]"
    action.mkdir()
    for name in ("lineage.sh", "report.py"):
        shutil.copyfile(ROOT / name, action / name)
    paths = {"GITHUB_ACTION_PATH": action.as_posix()}
    if fallback:
        paths = {"GITHUB_ACTION_PATH": "", "WF_ACTION_PATH": action.as_posix()}
    proc = run_step(
        tmp_path,
        stub=AUDIT,
        inputs={"candidate": "a"},
        shell="/bin/bash" if sys.platform == "darwin" else BASH,
        extra_env=paths,
    )
    assert proc.returncode == 0, proc.stderr
    assert not (tmp_path / "owned").exists()
    assert read_outputs(tmp_path)["passed"] == "true"


def test_offline_probe_uses_user_site_and_ignores_checkout(tmp_path):
    # Virtual environments usually disable the user site. Run the underlying
    # interpreter with a private user base and no installed wheels required.
    python = Path(sys._base_executable).as_posix()
    env = {"PYTHONUSERBASE": str(tmp_path / "user base"), "PYTHONNOUSERSITE": ""}
    site = Path(subprocess.check_output(
        [python, "-B", "-m", "site", "--user-site"], env={**os.environ, **env}, text=True
    ).strip())
    site.mkdir(parents=True)
    (site / "lz4.py").write_text("open('user-imported', 'w').close()\n", encoding="utf-8")
    for name in ("lz4.py", "sitecustomize.py"):
        (tmp_path / name).write_text("open('shadowed', 'w').close()\n", encoding="utf-8")
    proc = run_step(
        tmp_path,
        stub='python() { "$BASE_PYTHON" "$@"; }\nwflux() { echo "wflux 3.11.0"; }',
        install=True,
        inputs={"offline": "true", "install-zstd": "false", "install-lz4": "true"},
        extra_env={**env, "BASE_PYTHON": python, "PYTHONPATH": str(tmp_path)},
    )
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "user-imported").is_file()
    assert not (tmp_path / "shadowed").exists()


@pytest.mark.parametrize("offline", ["false", "true"])
def test_install_handles_crlf_version_and_empty_flags_on_bash_32(tmp_path, offline):
    stub = r"""
wflux() { printf 'wflux 3.11.0\r\n'; }
python() { printf '%s\n' "$*"; }
"""
    proc = run_step(
        tmp_path,
        stub=stub,
        install=True,
        inputs={"offline": offline, "install-zstd": "false"},
        shell="/bin/bash" if sys.platform == "darwin" else BASH,
    )
    assert proc.returncode == 0, proc.stderr
    assert ("pip install" in proc.stdout) == (offline == "false")


def test_invalid_offline_does_not_attempt_online_install(tmp_path):
    proc = run_step(
        tmp_path,
        stub='python() { echo INSTALL; }\nwflux() { echo "wflux 3.11.0"; }',
        install=True,
        inputs={"offline": "TRUE "},
    )
    assert proc.returncode == 2 and "INSTALL" not in proc.stdout


def test_version_probe_does_not_expose_raw_diagnostics_or_runner_files(tmp_path):
    stub = r"""
wflux() {
  printf '\377::warning::INJECT\n' >&2
  test -z "$GITHUB_OUTPUT$GITHUB_STEP_SUMMARY" || return 1
  printf 'wflux 3.11.0\n'
}
"""
    proc = run_step(tmp_path, stub=stub, install=True, inputs={"offline": "true", "install-zstd": "false"})
    assert proc.returncode == 0 and "INJECT" not in proc.stderr + proc.stdout


def test_all_workflow_scripts_keep_expressions_out_of_shell():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8"))
    steps = DOC["runs"]["steps"] + [s for job in workflow["jobs"].values() for s in job["steps"]]
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"]
            subprocess.run([BASH, "-n"], input=step["run"].encode(), check=True)
        if "uses" in step and step["uses"] != "./":
            ref = step["uses"].partition("@")[2]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)


def run_truth(tmp_path, *argv):
    return subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(ROOT / "scripts/verify_doc_truth.py"), *argv],
        env=runner_env(tmp_path),
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=40,
    )


def test_doc_probes_do_not_publish_synthetic_github_outputs(tmp_path):
    for name in ("outputs", "summary"):
        (tmp_path / name).write_bytes(b"original\n")
    proc = run_truth(tmp_path, "--require-cli")
    assert proc.returncode == 0, proc.stderr
    for name in ("outputs", "summary"):
        assert (tmp_path / name).read_bytes() == b"original\n"


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("action.yml", b"runs: missing"),
        ("report.py", b"def broken("),
        ("README.md", b"\x80"),
        ("README.md", None),
    ],
)
def test_unreadable_doc_sources_fail_cleanly(tmp_path, name, content):
    for file in ("action.yml", "report.py", "README.md", "lineage.sh"):
        if file != name:
            shutil.copyfile(ROOT / file, tmp_path / file)
    if content:
        (tmp_path / name).write_bytes(content)
    proc = run_truth(tmp_path, "--root", str(tmp_path))
    assert proc.returncode == 1 and "verify_doc_truth: FAILED" in proc.stderr
    assert name in proc.stderr and "Traceback" not in proc.stderr


def test_doc_snippets_reject_duplicate_and_blank_inputs(tmp_path):
    for file in ("action.yml", "report.py", "README.md", "lineage.sh"):
        shutil.copyfile(ROOT / file, tmp_path / file)
    readme = tmp_path / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8").replace(
            "    candidate: results/candidate.mcap",
            "    candidate: results/candidate.mcap\n    candidate: ' '",
        ),
        encoding="utf-8",
    )
    proc = run_truth(tmp_path, "--root", str(tmp_path))
    assert (
        proc.returncode == 1
        and "duplicate" in proc.stderr
        and "missing required input 'candidate'" in proc.stderr
    )


@pytest.mark.parametrize("field", ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_PATH"])
def test_artifacts_cannot_target_runner_files(tmp_path, field):
    protected = tmp_path / "runner-command"
    protected.write_bytes(b"")
    alias = tmp_path / "alias"
    os.link(protected, alias)
    proc = run_step(
        tmp_path,
        stub="wflux() { echo CALLED; }",
        inputs={"candidate": "a", "json-path": str(alias)},
        extra_env={field: str(protected)},
    )
    assert proc.returncode == 2 and "CALLED" not in proc.stdout
    assert ("FAIL_CLI_ERROR" in protected.read_text()) == (field == "GITHUB_OUTPUT")


@pytest.mark.parametrize(
    ("mode", "candidate"),
    [
        ("audit", "-warehouse 音.mcap"),
        ("diff", "-warehouse 音.mcap"),
        ("batch", "fleet"),
        ("gate", "-warehouse 音.mcap"),
        ("mod-gate", "-warehouse 音.mcap"),
        ("curate", "rollout.jsonl"),
        ("chunk-audit", "rollout.jsonl"),
        ("sim-check", "sim.json"),
    ],
)
def test_real_cli_current_receipt(tmp_path, mode, candidate):
    from worldflux_cli.samples import build_warehouse_mcap_bytes

    baseline = "-warehouse 音.mcap"
    (tmp_path / baseline).write_bytes(build_warehouse_mcap_bytes())
    (tmp_path / "fleet").mkdir()
    shutil.copyfile(tmp_path / baseline, tmp_path / "fleet" / baseline)
    (tmp_path / "rollout.jsonl").write_text(
        "".join(
            json.dumps(
                {
                    "frame_index": i,
                    "episode_index": 0,
                    "action": [i / 90],
                    "observation.state": [i / 90],
                    "timestamp": i / 30,
                }
            )
            + "\n"
            for i in range(64)
        ),
        encoding="utf-8",
    )
    (tmp_path / "sim.json").write_text('{"control_hz":30,"action_dim":1}', encoding="utf-8")
    inputs = {
        "mode": mode,
        "candidate": candidate,
        "json-path": "-reports 音/receipt.json",
        "fail-on": "none",
    }
    if mode in {"diff", "mod-gate"}:
        inputs["baseline"] = baseline
    proc = run_step(
        tmp_path,
        stub='wflux() { "$LIVE_PYTHON" -I -B -m worldflux_cli.cli "$@"; }',
        inputs=inputs,
        extra_env={"LIVE_PYTHON": sys.executable},
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    fields = read_outputs(tmp_path)
    assert fields["outcome"] != "error" and fields["report_sha256"]
    assert Path(fields["json_path"]) == Path(inputs["json-path"])
    assert json.loads((tmp_path / fields["json_path"]).read_bytes())
    assert fields["report_sha256"] in (tmp_path / "summary").read_text(encoding="utf-8")


@pytest.mark.parametrize("pin", [DIGEST, DIGEST.upper(), "", None, 0, DIGEST + "\npassed=true"])
def test_ci_lineage_fixture_validates_output(tmp_path, pin):
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["inspect-delivery"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == "fixture")
    (tmp_path / "record.json").write_text(
        json.dumps({"verdict": "RECORDED", "events": [{}, {}], "lineage_sha256": pin}),
        encoding="utf-8",
    )
    for file in ("accepted.json", "conversion-result.json"):
        (tmp_path / file).touch()
    proc = subprocess.run(
        [BASH, "-eo", "pipefail", "-c", "wflux() { :; }\n" + script],
        cwd=tmp_path,
        env=runner_env(tmp_path),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if pin == DIGEST:
        assert proc.returncode == 0 and (tmp_path / "outputs").read_bytes() == f"pin={pin}\n".encode()
    else:
        assert proc.returncode != 0 and not (tmp_path / "outputs").exists()
        assert "Traceback" not in proc.stderr


@pytest.mark.parametrize("stage", ["result", "summary"])
def test_cleanup_on_mktemp_failure(tmp_path, stage):
    stub = r"""
mktemp() {
  if [[ "$1" == */"$STAGE".* ]]; then echo "INJECT" >&2; return 1; fi
  command mktemp "$@"
}
wflux() { echo CALLED; }
"""
    proc = run_step(tmp_path, stub=stub, inputs={"candidate": "a"}, extra_env={"STAGE": stage})
    assert proc.returncode == 2 and "CALLED" not in proc.stdout and "INJECT" not in proc.stderr
    assert read_outputs(tmp_path)["outcome"] == "error"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX named pipe")
def test_onnx_fifo_rejected_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "fifo.ONNX")
    proc = run_step(tmp_path, stub="wflux() { echo CALLED; }", inputs={"candidate": "fifo.ONNX"})
    assert proc.returncode == 2 and "CALLED" not in proc.stdout
    assert read_outputs(tmp_path)["outcome"] == "error"


def test_real_delivery_conversion_and_pinned_lineage(tmp_path):
    """Run the CI example's synthetic lot through all three public action modes."""
    ci = yaml.safe_load((ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8"))
    steps = ci["jobs"]["inspect-delivery"]["steps"]
    stub = 'wflux() { "$LIVE_PYTHON" -I -B -m worldflux_cli.cli "$@"; }'
    env = {"LIVE_PYTHON": sys.executable}
    accepted = pin = None
    for step in steps:
        if step.get("id") == "conversion_drift":
            break
        if step.get("uses") == "./":
            inputs = step["with"].copy()
            if inputs["mode"] == "lineage":
                assert pin
                inputs["lineage-sha256"] = pin
            (tmp_path / "outputs").unlink(missing_ok=True)
            proc = run_step(tmp_path, stub=stub, inputs=inputs, extra_env=env)
            assert proc.returncode == 0, (proc.stdout, proc.stderr)
            fields = read_outputs(tmp_path)
            assert fields["outcome"] == "pass" and fields["exit_code"] == "0"
            receipt = json.loads((tmp_path / fields["json_path"]).read_bytes())
            assert fields["verdict"] == receipt["verdict"]
            assert fields["report_sha256"] == receipt["report_sha256"]
            if inputs["mode"] == "accept":
                accepted = fields["report_sha256"]
            elif inputs["mode"] == "verify-conversion":
                assert accepted and receipt["target_acceptance_sha256"] == accepted
            else:
                assert fields["verdict"] == "VERIFIED" and receipt["lineage_sha256"] == pin
                return
        elif step.get("id") == "fixture" or step.get("name", "").startswith(
            ("Stage a numeric", "Bind conversion")
        ):
            (tmp_path / "outputs").unlink(missing_ok=True)
            subprocess.run(
                [BASH, "-eo", "pipefail", "-c", stub + "\n" + step["run"]],
                cwd=tmp_path,
                env={**runner_env(tmp_path), **env},
                capture_output=True,
                check=True,
                timeout=30,
            )
            if step.get("id") == "fixture":
                pin = (tmp_path / "outputs").read_text(encoding="utf-8").strip().removeprefix("pin=")
    pytest.fail("The CI example did not reach the pinned lineage step")


@pytest.mark.parametrize(
    ("mode", "verdict", "passed", "count", "rc", "outcome"),
    [
        ("diff", "CLEAN", True, 3, 0, "pass"),
        ("diff", "PARTIAL_CLEAN_INCOMPLETE_COVERAGE", False, 0, 0, "incomplete"),
        ("diff", "REGRESSION_DETECTED", False, 1, 0, "finding"),
        ("gate", "RELEASE_BLOCKED", False, 1, 2, "finding"),
        ("gate", "INSUFFICIENT_COVERAGE", False, 1, 2, "incomplete"),
        ("mod-gate", "MOC_REVIEW_REQUIRED_R1508", False, 2, 1, "finding"),
        ("mod-gate", "SUBSTANTIAL_MODIFICATION_CE_TRIGGER", False, 1, 2, "finding"),
        ("check-onnx-budget", "OVER_BUDGET", False, 1, 0, "finding"),
    ],
)
def test_advisory_preserves_current_cli_decision(tmp_path, mode, verdict, passed, count, rc, outcome):
    raw = f"verdict={verdict}\npassed={str(passed).lower()}\nfailure_count={count}\nreport_sha256={DIGEST}\n"
    proc = publish(tmp_path, mode, raw.encode(), rc)
    assert proc.returncode == 0
    fields = read_outputs(tmp_path)
    assert fields["outcome"] == outcome and fields["exit_code"] == str(rc)
    assert fields["verdict"] == verdict and fields["failure_count"] == str(count)


def test_wheelhouse_dash_and_pip_failure(tmp_path):
    path = "-wheel house 音 [x]"
    (tmp_path / path).mkdir()
    stub = r"""
python() { printf '%s\0' "$@" > install.args; echo '::notice::untrusted' >&2; return 19; }
wflux() { echo CALLED; }
"""
    proc = run_step(tmp_path, stub=stub, install=True, inputs={"offline": "true", "wheelhouse-dir": path})
    assert proc.returncode == 19 and "CALLED" not in proc.stdout
    args = (tmp_path / "install.args").read_bytes().decode().split("\0")
    assert "--no-index" in args and ("--find-links=" + path) in args
    assert "::stop-commands::" in proc.stdout and "::notice::untrusted" in proc.stdout


@pytest.mark.parametrize("mode", ["audit", "onnx-budget"])
def test_real_onnx_checkpoint(tmp_path, mode):
    import hashlib

    # Minimal ModelProto with a MatMul node and four finite float weights.
    tensor = b"\x08\x04\x10\x01\x42\x01w\x4a\x10" + bytes(16)
    graph = b"\x0a\x08\x22\x06MatMul\x12\x01g\x2a" + bytes([len(tensor)]) + tensor
    model = b"\x08\x08\x3a" + bytes([len(graph)]) + graph
    name = "-check 音.ONNX"
    (tmp_path / name).write_bytes(model)
    proc = run_step(
        tmp_path,
        stub='wflux() { "$LIVE_PYTHON" -I -B -m worldflux_cli.cli "$@"; }',
        inputs={"candidate": name, "mode": mode, "json-path": "-checkpoint.json", "fail-on": "none"},
        extra_env={"LIVE_PYTHON": sys.executable},
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    fields = read_outputs(tmp_path)
    assert fields["outcome"] != "error"
    assert fields["report_sha256"] == hashlib.sha256(model).hexdigest()
    assert fields["report_sha256"] == json.loads((tmp_path / fields["json_path"]).read_bytes())["file_sha256"]


def test_no_summary_write_when_already_full(tmp_path):
    prefix = b"!" * 1024 * 1024
    (tmp_path / "summary").write_bytes(prefix)
    proc = publish(tmp_path, "sim-check", SIM)
    assert proc.returncode == 0 and "::warning::" in proc.stdout
    assert (tmp_path / "summary").read_bytes() == prefix


def test_summary_write_errors_do_not_hide_failed_cli(tmp_path):
    proc = publish(tmp_path, "sim-check", SIM, 137, GITHUB_STEP_SUMMARY=str(tmp_path))
    assert proc.returncode == 137 and "GITHUB_STEP_SUMMARY" in proc.stderr
    assert_error(tmp_path, proc, 137)


def test_output_unicode_separator_is_not_a_new_field(tmp_path):
    value = "計測\u2028passed=false\u0085other=2"
    proc = publish(tmp_path, "audit", (CLEAN + f"json_path={value}\n").encode(), WF_JSON=value)
    assert proc.returncode == 0 and read_outputs(tmp_path)["json_path"] == value
