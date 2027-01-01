"""Publish one checked, current-run result from the composite action."""

from __future__ import annotations

import html
import json
import math
import os
import re
import stat
import sys
from itertools import accumulate
from pathlib import Path
from typing import BinaryIO, TypeVar

FIELDS = (
    "passed",
    "failure_count",
    "verdict",
    "report_sha256",
    "report_path",
    "json_path",
    "sarif_path",
    "junit_path",
    "outcome",
    "exit_code",
    "baseline_input_status",
    "candidate_input_status",
    "input_contract_sha256",
)
JSON_CHECKS = {
    "curate": "curation_sha256",
    "chunk-audit": "chunk_audit_sha256",
    "sim-check": "sim_check_sha256",
    "inspect-onnx": "file_sha256",
}
SUMMARY_LIMIT = 1024 * 1024
# The flat CLI command file should only contain paths and scalar fields.
# Full JSON receipts and CLI summary details have separate handling.
FIELD_FILE_LIMIT = 1024 * 1024
# JSON reports include all findings and can be much larger than the summary.
JSON_FILE_LIMIT = 128 * 1024 * 1024
JSON_DEPTH_LIMIT = 64
_STRING_SPAN = re.compile(rb'"[^"]*(?:"|\Z)')
_NON_BRACKETS = bytes(i for i in range(256) if i not in b"{}[]")
# Signed depth changes for opening (+1) and closing (-1) containers.
_DEPTH_STEPS = bytes.maketrans(b"{[}]", b"\x01\x01\xff\xff")
LOG_LIMIT = 1024 * 1024
CONTRACT_FIELDS = ("baseline_input_status", "candidate_input_status", "input_contract_sha256")
# Fixed-exit commands require a matching current verdict before the action
# can apply advisory policy. The documentation checker reads these maps.
FIXED_EXITS = {
    "gate": {"RELEASE_APPROVED": 0, "RELEASE_BLOCKED": 2, "INSUFFICIENT_COVERAGE": 2},
    "mod-gate": {
        "NON_SUBSTANTIAL_WITHIN_ENVELOPE": 0,
        "MOC_REVIEW_REQUIRED_R1508": 1,
        "SUBSTANTIAL_MODIFICATION_CE_TRIGGER": 2,
    },
    "accept": {"ACCEPT": 0, "REJECT": 1, "INCOMPLETE": 3, "REVIEW": 4},
    "verify-conversion": {"MATCH": 0, "MISMATCH": 1, "INCOMPLETE": 3},
    "lineage": {"VERIFIED": 0, "BROKEN": 1, "INCOMPLETE": 3},
}
# Other commands implement --fail-on themselves, so a zero exit alone
# does not establish a pass.
POLICY_VERDICTS = {
    "audit": {"PASS": True, "FAIL": False, "FAIL_CLOSED": False},
    "batch": {"PASS": True, "FAIL": False},
    "diff": {
        "CLEAN": True,
        "REGRESSION_DETECTED": False,
        "INCOMPARABLE": False,
        "PARTIAL_CLEAN_INCOMPLETE_COVERAGE": False,
    },
    "check-onnx-budget": {"WITHIN_BUDGET": True, "OVER_BUDGET": False, "INCONCLUSIVE_HOST_ONLY": False},
}


_T = TypeVar("_T")


def _unique_fields(pairs: list[tuple[str, _T]]) -> dict[str, _T]:
    fields: dict[str, _T] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate receipt field")
        fields[key] = value
    return fields


def _finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("non-finite number in receipt")
    return value


def _count(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError("invalid count or index")
    return value


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("expected a JSON object")
    return value


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TypeError("expected a JSON array")
    return value


def _check_json_depth(raw: bytes) -> None:
    """Bound nesting before decoding containers. json.loads validates syntax."""
    # Remove paired backslashes first so only an odd run escapes a quote.
    # UTF-8 continuation bytes cannot be mistaken for ASCII punctuation.
    if raw.find(b"\\") >= 0:
        raw = raw.replace(rb"\\", b"").replace(rb'\"', b"")

    # Bound regex substitution memory even for millions of tiny strings.
    # A string ending at the block boundary may continue into the next one.
    block_size = 64 * 1024
    quoted = False
    depth = 0
    for start in range(0, len(raw), block_size):
        block = raw[start : start + block_size]
        if quoted:
            block = b'"' + block
        quoted = block.count(b'"') % 2 == 1
        outside = _STRING_SPAN.sub(b"", block)
        steps = outside.translate(_DEPTH_STEPS, _NON_BRACKETS)
        # Accumulate in C even for dense arrays. Carry only the final depth.
        if max(accumulate(memoryview(steps).cast("b"), initial=depth)) > JSON_DEPTH_LIMIT:
            raise RecursionError("receipt nesting limit exceeded")
        depth += steps.count(1) - steps.count(255)


def _read_receipt(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > JSON_FILE_LIMIT:
            raise OverflowError("oversized JSON receipt")
        raw = stream.read(size + 1)
    if len(raw) != size:
        raise ValueError("receipt changed during read")
    text = raw.decode("utf-8-sig")
    _check_json_depth(raw)
    data = json.loads(
        text,
        object_pairs_hook=_unique_fields,
        parse_constant=_finite_float,
        parse_float=_finite_float,
    )
    return _object(data)


def _simulation_codes(data: dict[str, object], count: int) -> list[str]:
    findings = data["findings"]
    if not isinstance(findings, list):
        raise TypeError("missing simulation findings")
    codes: set[str] = set()
    errors = 0
    for item in findings:
        if (
            not isinstance(item, dict)
            or item["severity"] not in ("ERROR", "WARN")
            or not isinstance(item["code"], str)
            or not re.fullmatch(r"SR[0-9]{1,12}", item["code"])
        ):
            raise ValueError("invalid simulation finding")
        if item["severity"] == "ERROR":
            errors += 1
            codes.add(item["code"])
    if errors != count or ("warn_count" in data and _count(data["warn_count"]) != len(findings) - errors):
        raise ValueError("inconsistent simulation counts")
    shown = sorted(codes)[:10]
    if len(codes) > len(shown):
        shown.append(f"{len(codes) - len(shown)} more codes")
    return shown


def _chunk_count(data: dict[str, object]) -> int:
    escalation = data["escalation_detected"]
    if type(escalation) is not bool:
        raise ValueError("invalid escalation flag")
    integrity = _count(data.get("integrity_issue_count", 0))
    spikes = _count(data["boundary_spike_count"])
    for events, total, index in (
        (data.get("integrity_issues", []), integrity, "frame_index_in_audit"),
        (data["boundary_spikes"], spikes, "step"),
    ):
        # The CLI caps the number of examples independently of the total.
        if not isinstance(events, list) or len(events) > total or bool(events) != bool(total):
            raise ValueError("inconsistent chunk examples")
        for event in events:
            _count(event["episode_index"])
            _count(event[index])
    return (
        spikes + integrity + _count(data["stall_count"]) + _count(data["stale_repeat_runs"]) + int(escalation)
    )


def guidance(command: str, data: dict[str, object], codes: list[str]) -> str:
    """Keep annotations useful without echoing filenames or free-form input."""
    if command == "inspect-onnx":
        if data.get("tensor_issue_count"):
            return "Review malformed tensor storage, dtype and dimension findings in the ONNX receipt."
        return "Inspect non-finite weights and verify any external tensor data before loading the checkpoint."
    if command == "sim-check":
        return f"Review simulation and deployment settings for {', '.join(codes) or 'the flagged checks'}."
    if command == "curate":
        if data.get("verdict") == "REVIEW":
            return "Review the dataset warnings before training. No episodes were quarantined."
        episodes = [str(i) for i in _array(data["quarantine_episode_indices"])[:5]]
        if episodes:
            return f"Review flagged episodes before training, starting with {', '.join(episodes)}."
        return "Review action and state variation, calibration and dataset findings before training."
    if data.get("integrity_issues"):
        issue = _object(_array(data["integrity_issues"])[0])
        return f"Check episode {issue['episode_index']} at input row {issue['frame_index_in_audit']} for incomplete action data."
    if data["boundary_spikes"]:
        peak = _object(_array(data["boundary_spikes"])[0])
        return f"Inspect the largest action jump in episode {peak['episode_index']} at frame {peak['step']}."
    return f"Check the control rate and timing. Found {data['stall_count']} stalls and {data['stale_repeat_runs']} stale runs."


def json_result(command: str, code: int, path: Path) -> tuple[dict[str, str], int]:
    allowed = (0, 2) if command == "inspect-onnx" else (0, 1)
    if code not in allowed:
        raise ValueError("command did not finish")
    if command == "inspect-onnx":
        onnx_fail_on = os.environ.get("WF_ONNX_FAIL_ON", "none")
        if code == 2 and onnx_fail_on not in ("nan-weights", "any-issue"):
            raise ValueError("unexpected rc=2 for inspect-onnx under active fail-on contract")
    data = _read_receipt(path)
    codes: list[str] = []
    digest = data[JSON_CHECKS[command]]
    if not isinstance(digest, str):
        raise TypeError("invalid receipt digest")
    count = code
    verdict = "FAIL" if code else "PASS"
    if command == "inspect-onnx":
        required_keys = (
            "nan_inf_weight_count",
            "tensor_issue_count",
            "has_external_data",
            "external_data_missing",
            "numeric_coverage",
        )
        if any(k not in data for k in required_keys):
            raise ValueError("incomplete ONNX receipt")
        expected_sha = os.environ.get("WF_EXPECTED_FILE_SHA256", "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha) or digest != expected_sha:
            raise ValueError("ONNX receipt digest missing or does not match target file")
        invalid = _count(data["nan_inf_weight_count"])
        storage = _count(data["tensor_issue_count"])
        has_ext = data["has_external_data"]
        ext_miss = data["external_data_missing"]
        if type(has_ext) is not bool or type(ext_miss) is not bool:
            raise ValueError("invalid external data flags")
        if "external_data_present" in data and (
            type(data["external_data_present"]) is not bool or data["external_data_present"] != has_ext
        ):
            raise ValueError("contradictory external_data_present flag")
        if ext_miss and not has_ext:
            raise ValueError("external_data_missing without has_external_data")
        if "external_data_verified" in data and type(data["external_data_verified"]) is not bool:
            raise ValueError("invalid external_data_verified flag")
        if data.get("external_data_verified") is True and not has_ext:
            raise ValueError("external_data_verified without has_external_data")
        if ext_miss and data.get("external_data_verified") is True:
            raise ValueError("external_data_missing cannot be true with external_data_verified=true")
        if onnx_fail_on not in ("none", "nan-weights", "any-issue"):
            raise ValueError("unsupported WF_ONNX_FAIL_ON value")
        if data["numeric_coverage"] not in ("COMPLETE", "INCOMPLETE"):
            raise ValueError("invalid numeric_coverage value")
        external = ext_miss or (has_ext and data.get("external_data_verified") is not True)
        if (external or storage > 0) and data["numeric_coverage"] != "INCOMPLETE":
            raise ValueError("inconsistent numeric_coverage for external/storage issue")
        if not (external or storage > 0) and data["numeric_coverage"] != "COMPLETE":
            raise ValueError("inconsistent numeric_coverage for clean external/storage state")
        count = invalid + int(external) + storage
        if onnx_fail_on == "nan-weights":
            expected_rc = 2 if (invalid > 0 or data["numeric_coverage"] != "COMPLETE") else 0
            if code != expected_rc:
                raise ValueError("exit code mismatch under nan-weights contract")
        elif onnx_fail_on == "any-issue":
            expected_rc = 2 if (invalid > 0 or has_ext or data["numeric_coverage"] != "COMPLETE") else 0
            if code != expected_rc:
                raise ValueError("exit code mismatch under any-issue contract")
        verdict = "INSPECTED"
        if invalid:
            verdict = "FAIL_NAN_WEIGHTS"
        elif external:
            verdict = "FAIL_EXTERNAL_DATA"
        elif storage:
            verdict = "FAIL_TENSOR_STORAGE"
        elif onnx_fail_on == "any-issue" and has_ext and code == 2:
            count = 1
            verdict = "FAIL_EXTERNAL_DATA"
        code = 2 if count else 0
    elif command == "sim-check":
        count = _count(data["error_count"])
        codes = _simulation_codes(data, count)
        if (
            data["passed"] is not (code == 0)
            or bool(count) != bool(code)
            or data.get("verdict", verdict) != verdict
        ):
            raise ValueError("inconsistent simulation result")
    else:
        coverage = _object(data["coverage"])["status"]
        if data["present"] is not True or coverage not in ("complete", "partial"):
            raise ValueError("invalid action coverage")
        partial = coverage == "partial"
        if command == "chunk-audit":
            count = _chunk_count(data)
            severity = "NOT_EVALUATED" if partial else verdict
            if (
                data["passed"] is not (code == 0)
                or (not partial and bool(count) != bool(code))
                or data.get("severity", severity) != severity
            ):
                raise ValueError("inconsistent action result")
        else:
            decision = data["verdict"]
            if not isinstance(decision, str):
                raise TypeError("invalid curation verdict")
            verdict = decision
            indices = _array(data["quarantine_episode_indices"])
            if indices and verdict not in ("FAIL", "INCOMPLETE"):
                raise ValueError("invalid quarantine list")
            for index in indices:
                _count(index)
            if partial:
                if verdict != "INCOMPLETE":
                    raise ValueError("inconsistent partial coverage")
            elif verdict == "REVIEW":
                if code != int(os.environ.get("WF_FAIL_ON") == "review"):
                    raise ValueError("inconsistent review status")
                count = 0
            elif verdict == "FAIL" and code:
                count = max(1, len(indices))
            elif verdict != "PASS" or code:
                raise ValueError("inconsistent curation result")
        if partial:
            if code != 1:
                raise ValueError("expected a nonzero exit for partial coverage")
            verdict, count, code = "INSUFFICIENT_COVERAGE", 1, 2

    return {
        "guidance": guidance(command, data, codes)
        if (code or verdict == "REVIEW") and verdict != "INSUFFICIENT_COVERAGE"
        else "",
        "passed": "false" if code else "true",
        "failure_count": str(count),
        "verdict": verdict,
        "report_sha256": digest,
        "json_path": os.environ.get("WF_JSON", ""),
    }, code


def _cli_fields(command: str, code: int, path: Path) -> dict[str, str]:
    # Match the runner's LF/CRLF grammar. Unicode line separators in paths
    # must not become additional fields via str.splitlines().
    with path.open("rb") as stream:
        raw = stream.read(FIELD_FILE_LIMIT + 1)
    if len(raw) > FIELD_FILE_LIMIT:
        raise ValueError("oversized CLI output fields")
    text = raw.decode("utf-8").replace("\r\n", "\n")
    if "\r" in text or "\x00" in text:
        raise ValueError("invalid control character in CLI output")
    pairs = []
    for line in text.removesuffix("\n").split("\n"):
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch("[a-zA-Z0-9_]+", key):
            raise ValueError("invalid output line")
        pairs.append((key, value))
    fields = _unique_fields(pairs)
    verdict, passed = fields["verdict"], fields["passed"] == "true"
    policy = os.environ.get("WF_FAIL_ON", "")
    if command in FIXED_EXITS:
        if FIXED_EXITS[command].get(verdict) != code or passed != (code == 0):
            raise ValueError("inconsistent verdict and exit code")
    else:
        if POLICY_VERDICTS[command].get(verdict) is not passed:
            raise ValueError("invalid verdict or pass flag")
        if command == "diff" and verdict in ("INCOMPARABLE", "PARTIAL_CLEAN_INCOMPLETE_COVERAGE"):
            strict = policy == "regression-or-incomparable" or (
                not policy and os.environ.get("WF_INPUT_CONTRACT")
            )
            expected = 3 if strict else 0
        else:
            expected = 0 if passed or policy == "none" else 2
        if code != expected:
            raise ValueError("inconsistent CLI exit")
    # A clean diff can still have failing candidate checks. Mod-gate counts
    # triggered legal criteria separately from its aggregate decision.
    if command not in ("diff", "mod-gate") and passed != (fields["failure_count"] == "0"):
        raise ValueError("inconsistent failure count")
    if command == "lineage":
        pin = os.environ.get("WF_PIN", "")
        if (
            not re.fullmatch(r"[0-9a-f]{64}", pin)
            or policy not in ("", "not-verified")
            or fields["failure_count"] != ("0" if passed else "1")
            or (passed and fields.get("lineage_sha256") != pin)
        ):
            raise ValueError("inconsistent lineage evidence")
    if command != "diff" or not os.environ.get("WF_INPUT_CONTRACT"):
        for key in CONTRACT_FIELDS:
            fields.pop(key, None)
    # Guidance is generated locally. Never render free-form fields supplied
    # by the command as a workflow annotation.
    fields.pop("guidance", None)
    for key, env in (
        ("json_path", "WF_JSON"),
        ("report_path", "WF_REPORT"),
        ("sarif_path", "WF_SARIF"),
        ("junit_path", "WF_JUNIT"),
    ):
        requested = os.environ.get(env, "")
        if env in os.environ and not requested:
            fields.pop(key, None)
            continue
        # The CLI flattens CR and LF in its single-line receipt. Restore the
        # configured path only if this invocation actually reported it.
        if ("\n" in requested or "\r" in requested) and fields.get(key) == str(Path(requested)).replace(
            "\r", " "
        ).replace("\n", " "):
            fields[key] = requested
    return fields


def evaluate(command: str, code: int, path: Path) -> tuple[dict[str, str], int]:
    if command in JSON_CHECKS:
        result, code = json_result(command, code, path)
    else:
        result = _cli_fields(command, code, path)
    if (
        result["passed"] not in {"true", "false"}
        or not re.fullmatch(r"[A-Z0-9_]+", result["verdict"])
        or not re.fullmatch(r"0|[1-9][0-9]{0,19}", result["failure_count"])
        or not re.fullmatch(r"[0-9a-f]{64}", result["report_sha256"])
    ):
        raise ValueError("invalid or missing result fields")
    if command == "diff" and os.environ.get("WF_INPUT_CONTRACT"):
        statuses = {result["baseline_input_status"], result["candidate_input_status"]}
        if not statuses <= {"PASS", "FAIL", "INDETERMINATE"} or not re.fullmatch(
            r"[0-9a-f]{64}", result["input_contract_sha256"]
        ):
            raise ValueError("missing or invalid input contract evidence")
        if statuses != {"PASS"} and result["verdict"] != "INCOMPARABLE":
            raise ValueError("inconsistent input contract result")
    if code and result["passed"] == "true":
        raise ValueError("command failed after reporting a pass")
    result["outcome"] = "pass" if result["passed"] == "true" else "finding"
    if result["verdict"] == "REVIEW":
        result["outcome"] = "review"
    if result["verdict"] in {"INSUFFICIENT_COVERAGE", "INCOMPARABLE", "PARTIAL_CLEAN_INCOMPLETE_COVERAGE"}:
        result["outcome"] = "incomplete"
    if command in ("accept", "verify-conversion", "lineage") and result["verdict"] == "INCOMPLETE":
        result["outcome"] = "incomplete"
    if os.environ.get("WF_FAIL_ON") == "none" and (command in JSON_CHECKS or command in FIXED_EXITS):
        code = 0
    return result, code


def _output_line(key: str, value: str) -> str:
    if "\r" not in value and "\n" not in value:
        return f"{key}={value}\n"
    lines = set(value.splitlines())
    index = 0
    while (delimiter := f"WF_END_{index}") in lines:
        index += 1
    return f"{key}<<{delimiter}\n{value}\n{delimiter}\n"


def _display_text(raw: bytes) -> str:
    """Sanitize display copies only. Never repair a malformed receipt or path."""
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    # Remove complete ANSI CSI and OSC sequences, including their C1 forms.
    text = re.sub(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d\r\n]*(?:\x07|\x1b\\|\x9c)", "", text)
    # Preserve LF and tabs. Mark remaining controls and Unicode Bidi_Control
    # characters visibly so text on either side cannot silently join or reorder.
    return re.sub(
        r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]+", "\ufffd", text
    )


def _diagnostics() -> int:
    """Drain even a truncated log so that SIGPIPE cannot change the CLI exit."""
    raw = sys.stdin.buffer.read(LOG_LIMIT + 1)
    rendered = _display_text(raw[:LOG_LIMIT]).encode("utf-8")
    sys.stdout.write(rendered[:LOG_LIMIT].decode("utf-8", errors="ignore"))
    if len(raw) > LOG_LIMIT or len(rendered) > LOG_LIMIT:
        print("\n[WorldFlux diagnostics truncated]")
        while sys.stdin.buffer.read(65536):
            pass
    return 0


def _runner_file(path: Path) -> BinaryIO:
    # An invalid runner destination (notably a FIFO) must not hang the gate.
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("invalid runner file")
        return os.fdopen(fd, "ab")
    except OSError:
        os.close(fd)
        raise


def _write_summary(path: Path, summary: str, details: Path | None) -> None:
    """Keep the checked verdict and add only complete, inert CLI details."""
    with _runner_file(path) as stream:
        remaining = SUMMARY_LIMIT - os.fstat(stream.fileno()).st_size
        body = summary.encode()
        if len(body) > remaining:
            print("::warning::WorldFlux summary omitted because the step summary is full.")
            return
        if details:
            with details.open("rb") as source:
                raw = source.read(remaining + 1)
            if raw:
                # CLI Markdown may contain user-controlled table cells, links,
                # HTML and code fences. Keep it readable as literal text.
                # A truncated read must never look complete after stripping ANSI.
                block = b""
                if len(raw) <= remaining:
                    literal = html.escape(_display_text(raw), quote=False)
                    block = f"<pre>{literal}</pre>\n\n".encode()
                if block and len(body) + len(block) <= remaining:
                    body += block
                else:
                    print("::warning::WorldFlux CLI details omitted to fit the step summary limit.")
        stream.write(body)


def publish(command: str, code: int, path: Path, details: Path | None = None) -> int:
    try:
        result, status = evaluate(command, code, path)
    except (ValueError, KeyError, OSError, TypeError, OverflowError, IndexError, RecursionError) as exc:
        # Exception messages can contain untrusted filenames and receipt values.
        if isinstance(exc, json.JSONDecodeError):
            reason = f"Invalid JSON at line {exc.lineno}, column {exc.colno}."
        elif isinstance(exc, UnicodeDecodeError):
            reason = "The result is not valid UTF-8."
        elif isinstance(exc, OSError):
            reason = "Could not read the current result file."
        elif isinstance(exc, RecursionError):
            reason = "The JSON result is nested too deeply."
        elif isinstance(exc, OverflowError):
            reason = "The result exceeds the supported limits."
        elif isinstance(exc, KeyError):
            reason = "A required result field is missing."
        else:
            reason = "Check the result fields and CLI exit code."
        result = {
            "passed": "false",
            "failure_count": "1",
            "verdict": "FAIL_CLI_ERROR",
            "outcome": "error",
        }
        status = code or 2
        note = f"No valid evaluation was produced. {reason}"
        details = None
        if command not in FIXED_EXITS and command not in POLICY_VERDICTS and command not in JSON_CHECKS:
            command = "check"
    else:
        if result["outcome"] == "incomplete":
            note = "Review input coverage and comparability before relying on this result."
        else:
            tip = result.get("guidance") or "See the check output or JSON receipt for details."
            note = f"Reported failures: {result['failure_count']}. {tip}"
    result["exit_code"] = str(code)
    if result["outcome"] != "pass":
        level = "error" if status else "warning"
        print(f"::{level}::WorldFlux {command} — {result['verdict']}. {note}")

    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        print("::error::GITHUB_OUTPUT is missing. Cannot publish WorldFlux results.", file=sys.stderr)
        return status or 2
    try:
        records = "".join(_output_line(key, result.get(key, "")) for key in FIELDS)
        with _runner_file(Path(output)) as stream:
            stream.write(records.encode())
    except (OSError, UnicodeError):
        print("::error::Could not write WorldFlux results to GITHUB_OUTPUT.", file=sys.stderr)
        return status or 2
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if os.environ.get("WF_GH_SUMMARY") == "true":
        if not summary:
            print("::warning::GITHUB_STEP_SUMMARY is missing. WorldFlux summary omitted.")
            return status
        body = f"## WorldFlux {command}\n\n**{result['verdict']}** · {note}\n\n"
        if result.get("report_sha256"):
            body += f"SHA-256: `{result['report_sha256']}`\n\n"
        try:
            _write_summary(Path(summary), body, details)
        except (OSError, UnicodeError):
            print("::error::Could not write WorldFlux results to GITHUB_STEP_SUMMARY.", file=sys.stderr)
            return status or 2
    return status


def main(argv: list[str]) -> int:
    if argv == ["--diagnostics"]:
        return _diagnostics()
    if len(argv) not in (3, 4) or not re.fullmatch("[0-9]{1,3}", argv[1]) or int(argv[1]) > 255:
        print("::error::Expected COMMAND EXIT_CODE RESULT [SUMMARY].", file=sys.stderr)
        return 2
    return publish(
        argv[0], int(argv[1]), Path(argv[2]), Path(argv[3]) if len(argv) == 4 and argv[3] else None
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
