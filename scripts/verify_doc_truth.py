"""Stdlib-only documentation truth verification harness for safety-gate-action.

Delegates all shared truth checks (versions, licenses, CDR/limits, exit codes,
ignore directives, CLI validation, links, and git helpers) to the vendored
byte-identical module scripts/_verify_doc_truth_shared.py — zero duplicated logic.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import os
import re
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BOOL_INPUTS = {
    "install-zstd",
    "install-lz4",
    "install-parquet",
    "install-video",
    "offline",
    "ignore-non-kinematic",
    "github-summary",
    "self-evolving-ml",
    "unforeseen",
}
_ALLOWED_FAIL_ON = frozenset(
    {
        "none",
        "unsafe-collision",
        "regression",
        "regression-or-incomparable",
        "any-failure",
        "over-budget",
        "not-accepted",
        "not-matched",
        "not-verified",
        "review",
        "issues",
    }
)
_REPORT_EXIT_MAP_KEYS: tuple[tuple[str, frozenset[str]], ...] = (
    ("lineage", frozenset({"VERIFIED", "BROKEN", "INCOMPLETE"})),
    ("accept", frozenset({"ACCEPT", "REJECT", "INCOMPLETE", "REVIEW"})),
    ("conversion", frozenset({"MATCH", "MISMATCH", "INCOMPLETE"})),
)


def _read_utf8(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path}: invalid UTF-8 at byte {exc.start}") from exc


@contextmanager
def _isolate_cli_probes():
    """A probe must never append its synthetic verdict to a runner command file."""
    saved = {name: os.environ.pop(name) for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY") if name in os.environ}
    try:
        yield
    finally:
        os.environ.update(saved)


def _load_vendored_shared_core(root: Path) -> Any:
    """Load scripts/_verify_doc_truth_shared.py, failing closed if missing from a real repo root."""
    root_shared = root / "scripts" / "_verify_doc_truth_shared.py"
    if root_shared.is_file():
        candidate = root_shared
    elif (root / "scripts" / "verify_doc_truth.py").is_file():
        raise FileNotFoundError(
            f"missing vendored shared truth module: {root_shared}"
        )
    else:
        candidate = Path(__file__).resolve().parent / "_verify_doc_truth_shared.py"
        if not candidate.is_file():
            raise FileNotFoundError(
                f"missing vendored shared truth module: {candidate}"
            )
    spec = importlib.util.spec_from_file_location("wf_shared_doc_truth", candidate)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load shared truth module from {candidate}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(spec.name, None)
        raise
    return mod


def _parse_semver(tag: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _is_plausible_next_release(pin_sv: tuple[int, int, int], base_sv: tuple[int, int, int]) -> bool:
    maj, min_, pat = base_sv
    return pin_sv in {base_sv, (maj, min_, pat + 1), (maj, min_ + 1, 0), (maj + 1, 0, 0)}


def _resolve_tag_commit_sha(groot: Path, tag: str, shared_core: Any) -> str | None:
    if not (groot / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(groot), "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
            capture_output=True,
            text=True,
            env=shared_core.clean_git_env(),
            check=False,
        )
    except OSError:
        return None
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def _resolve_tag_context(
    root: Path,
    shared_core: Any,
    *,
    git_root: Path | None = None,
    git_ref: str | None = None,
) -> tuple[str | None, str | None]:
    """Return (exact_tag, reachable_tag) for git_ref without deadlocking release commits."""
    groot = git_root if git_root is not None else root
    if not (groot / ".git").exists():
        return None, None
    env = shared_core.clean_git_env()
    target_ref = git_ref or "HEAD"
    exact_tag: str | None = None
    reachable_tag: str | None = None
    try:
        if git_ref:
            pts = subprocess.run(
                [
                    "git",
                    "-C",
                    str(groot),
                    "tag",
                    "--points-at",
                    target_ref,
                    "--list",
                    "v[0-9]*.[0-9]*.[0-9]*",
                    "--sort=-v:refname",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            if pts.returncode == 0 and pts.stdout.strip():
                exact_tag = pts.stdout.strip().splitlines()[0].strip()
        merged = subprocess.run(
            [
                "git",
                "-C",
                str(groot),
                "tag",
                "--merged",
                target_ref,
                "--list",
                "v[0-9]*.[0-9]*.[0-9]*",
                "--sort=-v:refname",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if merged.returncode == 0 and merged.stdout.strip():
            reachable_tag = merged.stdout.strip().splitlines()[0].strip()
        else:
            desc = subprocess.run(
                ["git", "-C", str(groot), "describe", "--tags", "--abbrev=0", target_ref],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            if desc.returncode == 0 and desc.stdout.strip():
                reachable_tag = desc.stdout.strip()
    except OSError:
        return None, None
    return exact_tag, reachable_tag


def parse_action_yml(action_yml: Path) -> tuple[list[str], str, str, list[str], list[str], list[str], dict[str, str]]:
    """Return (case_modes, mode_description, err_line, outputs, install_inputs, all_inputs, defaults)."""
    text = _read_utf8(action_yml)
    case_match = re.search(r'case "\$WF_MODE" in(.*?)\n        esac', text, re.DOTALL)
    if not case_match:
        raise ValueError(f'Could not find case "$WF_MODE" in {action_yml}')
    modes: list[str] = []
    for pat in re.findall(r"^          ([a-z0-9_|-]+)\)\s*$", case_match.group(1), re.MULTILINE):
        modes.extend(pat.split("|"))

    desc_match = re.search(r"  mode:\n    description:\s*'([^']+)'", text)
    mode_desc = desc_match.group(1) if desc_match else ""

    err_match = re.search(r'Unsupported WorldFlux action mode[^\n"]*', text)
    err_line = err_match.group(0) if err_match else ""

    inputs_section = text.split("\noutputs:\n", 1)[0]
    inputs_body = inputs_section.split("\ninputs:\n", 1)[1] if "\ninputs:\n" in inputs_section else inputs_section
    all_inputs: list[str] = []
    defaults: dict[str, str] = {}
    cur_input: str | None = None
    for line in inputs_body.splitlines():
        im = re.match(r"^  ([a-z0-9_-]+):\s*$", line)
        if im:
            cur_input = im.group(1)
            all_inputs.append(cur_input)
            continue
        dm = re.match(r"^    default:\s*(.+?)\s*$", line)
        if dm and cur_input:
            val = dm.group(1).strip().strip("'\"")
            if val:
                defaults[cur_input] = val
    install_inputs = [inp for inp in all_inputs if inp.startswith("install-")]

    out_match = re.search(r"\noutputs:\n(.*?)\nruns:\n", text, re.DOTALL)
    outputs = re.findall(r"^  ([a-z0-9_-]+):\s*$", out_match.group(1), re.MULTILINE) if out_match else []
    for label, names in (("input", all_inputs), ("output", outputs), ("mode", modes)):
        if not names or len(names) != len(set(names)):
            raise ValueError(f"{action_yml}: missing or duplicate {label} declarations")
    return modes, mode_desc, err_line, outputs, install_inputs, all_inputs, defaults


def _extract_mode_block(src: str, mode: str) -> str:
    """Extract the shell body of an `if ... WF_MODE ... == <mode>` block using indentation depth."""
    lines = src.splitlines()
    start_re = re.compile(rf'^(\s*)if\s+\[+\s*"\$\{{WF_MODE:-\}}"\s*==?\s*{re.escape(mode)}\s*\]+;\s*then\s*$')
    for idx, line in enumerate(lines):
        sm = start_re.match(line)
        if not sm:
            continue
        indent = sm.group(1)
        body: list[str] = []
        for cur in lines[idx + 1 :]:
            if re.match(rf"^{re.escape(indent)}(?:elif\b|else\b|fi\b)", cur):
                break
            body.append(cur)
        return "\n".join(body)
    return ""


def derive_mode_required_inputs(action_yml: Path, lineage_sh: Path | None = None) -> dict[str, tuple[tuple[str, ...], ...]]:
    """Derive per-mode required input groups dynamically from action.yml and lineage.sh."""
    text = _read_utf8(action_yml)
    lin_text = _read_utf8(lineage_sh) if lineage_sh is not None and lineage_sh.is_file() else ""
    env_map: dict[str, str] = {}
    for m in re.finditer(r"^\s+(WF_[A-Z0-9_]+):\s*\$\{\{\s*inputs\.([a-z0-9_-]+)\s*\}\}", text, re.MULTILINE):
        env_map[m.group(1)] = m.group(2)

    case_m = re.search(r'case "\$WF_MODE" in(.*?)\n        esac', text, re.DOTALL)
    if not case_m:
        raise ValueError(f'Could not find case "$WF_MODE" in {action_yml}')
    pre_case = text[: case_m.start()]
    branches: dict[str, str] = {}
    cur_modes: list[str] = []
    cur_lines: list[str] = []
    for line in case_m.group(1).splitlines():
        bm = re.match(r"^          ([a-z0-9_|-]+)\)\s*$", line)
        if bm:
            if cur_modes:
                for cm in cur_modes:
                    branches[cm] = "\n".join(cur_lines)
            cur_modes = bm.group(1).split("|")
            cur_lines = []
        elif line.strip() == ";;":
            if cur_modes:
                for cm in cur_modes:
                    branches[cm] = "\n".join(cur_lines)
            cur_modes = []
            cur_lines = []
        elif cur_modes:
            cur_lines.append(line)

    def _var_to_inputs(var: str) -> tuple[str, ...]:
        if var == "cand":
            return ("candidate", "policy")
        if var == "baseline_arg":
            return ("baseline",)
        if var in env_map:
            return (env_map[var],)
        return ()

    derived: dict[str, tuple[tuple[str, ...], ...]] = {}
    for mode, btext in branches.items():
        if mode == "audit-gate":
            continue
        groups: list[tuple[str, ...]] = []

        def _add(g: tuple[str, ...], target: list[tuple[str, ...]] = groups) -> None:
            if g and g not in target:
                target.append(g)

        aliases: dict[str, tuple[str, ...]] = {}
        for am in re.finditer(r'([a-z_]+)="\$\{([A-Za-z0-9_]+):-\$([A-Za-z0-9_]+)\}"', btext):
            opts: list[str] = []
            for v in (am.group(2), am.group(3)):
                for inp in _var_to_inputs(v):
                    if inp not in opts:
                        opts.append(inp)
            if opts:
                aliases[am.group(1)] = tuple(opts)
        for zm in re.finditer(r'\[\s*-z\s*"\$(?:\{)?([A-Za-z0-9_]+)(?::-[^}]*)?(?:\})?"\s*\]', btext):
            var = zm.group(1)
            _add(aliases[var] if var in aliases else _var_to_inputs(var))
        for src in (pre_case, lin_text):
            blk = _extract_mode_block(src, mode)
            if not blk:
                continue
            for fm in re.finditer(r"for\s+\w+\s+in\s+([^\n;]+)", blk):
                for vm in re.finditer(r"\$\{(WF_[A-Z0-9_]+):-([^}]*)\}", fm.group(1)):
                    if vm.group(2) == "":
                        _add(_var_to_inputs(vm.group(1)))
            for rm in re.finditer(
                r'!\s*"\$\{(WF_[A-Z0-9_]+):-\}"\s*=~|\[\s*-z\s*"\$\{?(WF_[A-Z0-9_]+)(?::-)?\}?"\s*\]',
                blk,
            ):
                _add(_var_to_inputs(rm.group(1) or rm.group(2)))
        derived[mode] = tuple(groups)
    return derived


def _extract_mode_hz_defaults(yml_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    case_m = re.search(r'case "\$WF_MODE" in(.*?)\n        esac', yml_text, re.DOTALL)
    if not case_m:
        return out
    for mode in ("onnx-budget", "chunk-audit"):
        bm = re.search(rf"^          {re.escape(mode)}\)\s*\n(.*?)\n\s+;;", case_m.group(1), re.DOTALL | re.MULTILINE)
        if not bm:
            continue
        hzm = re.search(r"\$\{WF_HZ:-(\d+)\}", bm.group(1))
        if hzm:
            out[mode] = hzm.group(1)
    return out


def _check_documented_defaults(readme: str, defaults: dict[str, str], ignore_map: dict[int, set[str]], shared_core: Any) -> list[str]:
    errors: list[str] = []
    if "mode" in defaults:
        dm = re.search(r"^\|\s*`([a-z0-9_-]+)`\s*\*\(default\)\*", readme, re.MULTILINE)
        if dm and dm.group(1) != defaults["mode"]:
            ln = readme[: dm.start()].count("\n") + 1
            if not shared_core._is_line_ignored(ignore_map, ln, "limits"):
                errors.append(f"README.md: documents default mode `{dm.group(1)}`, action.yml default is `{defaults['mode']}`")
    for inp, expected in defaults.items():
        pat_inline = re.compile(rf"`{re.escape(inp)}`[^.\n]{{0,90}}\(defaults?\s+(?:to\s+)?`([^`]+)`\)", re.IGNORECASE)
        for m in pat_inline.finditer(readme):
            if m.group(1) != expected:
                ln = readme[: m.start()].count("\n") + 1
                if not shared_core._is_line_ignored(ignore_map, ln, "limits"):
                    errors.append(f"README.md: documents `{inp}` default `{m.group(1)}`, action.yml default is `{expected}`")
        pat_bool = re.compile(rf"`{re.escape(inp)}:\s*'?(true|false)'?`\s*\(default\)", re.IGNORECASE)
        for m in pat_bool.finditer(readme):
            if m.group(1).lower() != expected.lower():
                ln = readme[: m.start()].count("\n") + 1
                if not shared_core._is_line_ignored(ignore_map, ln, "limits"):
                    errors.append(f"README.md: documents `{inp}` default `{m.group(1)}`, action.yml default is `{expected}`")
    return errors


def _check_sga_step_required(
    step_lineno: int,
    step_with: dict[str, str],
    all_modes: set[str],
    mode_required: dict[str, tuple[tuple[str, ...], ...]],
) -> list[str]:
    mode = step_with.get("mode", "audit")
    if mode == "audit-gate":
        mode = "gate"
    if mode not in all_modes or mode not in mode_required:
        return []
    errors: list[str] = []
    for group in mode_required[mode]:
        if not any(step_with.get(k, "").strip() for k in group):
            label = " or ".join(f"'{k}'" for k in group)
            errors.append(f"README.md:{step_lineno}: YAML step mode '{mode}' missing required input {label}")
    return errors


def _validate_yaml_and_pins(
    readme: str,
    root: Path,
    all_modes: set[str],
    all_inputs: set[str],
    all_outputs: set[str],
    mode_required: dict[str, tuple[tuple[str, ...], ...]],
    shared_core: Any,
    ignore_map: dict[int, set[str]],
    *,
    hardware_choices: set[str] | None = None,
    git_root: Path | None = None,
    git_ref: str | None = None,
    require_git_tags: bool = False,
) -> list[str]:
    errors: list[str] = []
    exact_tag, reachable_tag = _resolve_tag_context(root, shared_core, git_root=git_root, git_ref=git_ref)
    full_pins: list[tuple[int, str]] = []
    major_pins: list[tuple[int, str]] = []
    in_yaml = False
    fence_marker = ""
    in_sga_step = False
    sga_step_lineno = 0
    in_with = False
    with_indent = 0
    step_with: dict[str, str] = {}

    def _flush_step() -> None:
        nonlocal in_sga_step, in_with, step_with
        if in_sga_step:
            errors.extend(_check_sga_step_required(sga_step_lineno, step_with, all_modes, mode_required))
        in_sga_step = False
        in_with = False
        step_with = {}

    def _record_pin(lineno: int, pin: str) -> None:
        if shared_core._is_line_ignored(ignore_map, lineno, "version"):
            return
        if re.fullmatch(r"[0-9a-f]{40}", pin):
            return
        if re.match(r"^v1(?:\.|$)", pin):
            errors.append(f"README.md:{lineno}: stale action pin '@{pin}' (major version < 2)")
        elif re.fullmatch(r"v\d+\.\d+\.\d+", pin):
            full_pins.append((lineno, pin))
        elif re.fullmatch(r"v\d+", pin):
            major_pins.append((lineno, pin))
        else:
            errors.append(
                f"README.md:{lineno}: unpinned or invalid action ref '@{pin}' "
                "(pin an exact vX.Y.Z tag, vN major tag, or 40-char commit SHA)"
            )

    for lineno, line in enumerate(readme.splitlines(), start=1):
        stripped = line.strip()
        if not in_yaml and stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            m = re.match(rf"^({re.escape(ch)}{{3,}})", stripped)
            fence_marker = m.group(1) if m else ch * 3
            rest = stripped[len(fence_marker) :].strip().lower()
            lang = rest.split()[0] if rest else ""
            in_yaml = lang in ("yaml", "yml")
            continue
        if in_yaml and stripped.startswith(fence_marker):
            _flush_step()
            in_yaml = False
            fence_marker = ""
            continue
        if not in_yaml:
            for pm in re.finditer(r"worldflux/safety-gate-action@([A-Za-z0-9._-]+)", line):
                _record_pin(lineno, pm.group(1))
            continue

        for out_m in re.finditer(r"steps\.[a-zA-Z0-9_-]+\.outputs\.([a-zA-Z0-9_-]+)", line):
            if out_m.group(1) not in all_outputs:
                errors.append(f"README.md:{lineno}: YAML references unknown action output '{out_m.group(1)}'")

        tag_m = re.search(r"uses:\s*worldflux/safety-gate-action@([A-Za-z0-9._-]+)", line)
        if tag_m:
            _flush_step()
            in_sga_step = True
            sga_step_lineno = lineno
            _record_pin(lineno, tag_m.group(1))
            continue
        if re.match(r"^\s*-?\s*uses:\s*", line):
            _flush_step()
            continue
        with_m = re.match(r"^(\s*)with:\s*$", line)
        if with_m and in_sga_step:
            in_with = True
            with_indent = len(with_m.group(1))
            continue
        if in_with and stripped and not stripped.startswith("#"):
            cur_indent = len(line) - len(line.lstrip())
            if cur_indent <= with_indent:
                _flush_step()
            else:
                key_m = re.match(r"^\s*([a-z0-9_-]+)\s*:\s*(.*?)\s*(?:#.*)?$", line)
                if key_m:
                    k, raw_v = key_m.group(1), key_m.group(2).strip().strip("'\"")
                    if k in step_with:
                        errors.append(f"README.md:{lineno}: duplicate YAML action input '{k}'")
                    step_with[k] = raw_v
                    if k not in all_inputs:
                        errors.append(f"README.md:{lineno}: YAML snippet uses unknown action input '{k}'")
                    elif (
                        k == "hardware"
                        and hardware_choices
                        and raw_v
                        and not raw_v.startswith("${{")
                        and raw_v not in hardware_choices
                    ):
                        errors.append(
                            f"README.md:{lineno}: YAML snippet uses invalid hardware '{raw_v}' (allowed: {sorted(hardware_choices)})"
                        )
                    elif k == "fail-on" and raw_v and not raw_v.startswith("${{") and raw_v not in _ALLOWED_FAIL_ON:
                        errors.append(f"README.md:{lineno}: YAML snippet uses invalid fail-on '{raw_v}'")

        mode_m = re.match(r"^\s*mode:\s*['\"]?([a-z0-9_-]+)['\"]?\s*(?:#.*)?$", line)
        if mode_m and mode_m.group(1) not in all_modes:
            errors.append(f"README.md:{lineno}: YAML snippet uses unknown action mode '{mode_m.group(1)}'")
        bool_m = re.match(r"^\s*([a-z0-9-]+):\s*(.*?)\s*(?:#.*)?$", line)
        if bool_m and bool_m.group(1) in BOOL_INPUTS:
            val = bool_m.group(2).strip().strip("'\"")
            if val not in ("true", "false") and not val.startswith("${{"):
                errors.append(
                    f"README.md:{lineno}: invalid boolean value {bool_m.group(2)!r} for '{bool_m.group(1)}' (expected 'true' or 'false')"
                )

    _flush_step()
    distinct = sorted({p for _, p in full_pins})
    if len(distinct) > 1:
        errors.append(f"README.md: inconsistent full action tag pins: {distinct}")
    if full_pins:
        if exact_tag and _parse_semver(exact_tag) is not None:
            for lineno, pin in full_pins:
                if pin != exact_tag:
                    errors.append(f"README.md:{lineno}: stale/mismatched action pin '@{pin}' (commit is tagged '@{exact_tag}')")
        elif reachable_tag and _parse_semver(reachable_tag) is not None:
            min_sv = _parse_semver(reachable_tag)
            for lineno, pin in full_pins:
                pin_sv = _parse_semver(pin)
                if pin_sv is not None and min_sv is not None:
                    if pin_sv < min_sv:
                        errors.append(
                            f"README.md:{lineno}: stale action pin '@{pin}' (< reachable release tag '@{reachable_tag}')"
                        )
                    elif not _is_plausible_next_release(pin_sv, min_sv):
                        errors.append(
                            f"README.md:{lineno}: implausible future action pin '@{pin}' (reachable release tag is '@{reachable_tag}')"
                        )
        elif require_git_tags:
            errors.append("git tags unavailable; cannot verify action pin versions")
        else:
            print(
                "WARNING: no git tags found (pass --git-root or fetch tags); skipping tag pin comparison",
                file=sys.stderr,
            )
    elif require_git_tags and not exact_tag and not reachable_tag:
        errors.append("git tags unavailable; cannot verify action pin versions")
    expected_major: str | None = None
    if full_pins:
        expected_major = full_pins[0][1].split(".", 1)[0]
    elif exact_tag and _parse_semver(exact_tag) is not None:
        expected_major = exact_tag.split(".", 1)[0]
    elif reachable_tag and _parse_semver(reachable_tag) is not None:
        expected_major = reachable_tag.split(".", 1)[0]
    if expected_major:
        groot = git_root if git_root is not None else root
        latest_tag = exact_tag or reachable_tag
        latest_sha = _resolve_tag_commit_sha(groot, latest_tag, shared_core) if latest_tag else None
        for lineno, mpin in major_pins:
            if mpin != expected_major:
                errors.append(
                    f"README.md:{lineno}: inconsistent major action pin '@{mpin}' (expected '@{expected_major}')"
                )
            elif latest_tag and latest_sha:
                mpin_sha = _resolve_tag_commit_sha(groot, mpin, shared_core)
                if mpin_sha and mpin_sha != latest_sha:
                    errors.append(
                        f"README.md:{lineno}: stale moving major tag '@{mpin}' points to {mpin_sha[:7]}, not latest release '@{latest_tag}' ({latest_sha[:7]})"
                    )
    return errors


def _resolve_cli_src_snapshot(
    root: Path,
    eff_parent: Path,
    dest_dir: Path,
    shared_core: Any,
    *,
    siblings_from_head: bool,
    sibling_branch: str | None,
) -> Path | None:
    """Return sibling worldflux-cli src dir (isolated from HEAD when requested), or None."""
    pref_branch = sibling_branch or shared_core.current_git_branch(root)
    candidates = (
        (eff_parent / "worldflux-cli", "src"),
        (eff_parent / "worldflux-data", "packages/worldflux-cli/src"),
    )
    for repo_dir, src_rel in candidates:
        if not repo_dir.is_dir():
            continue
        if siblings_from_head and (repo_dir / ".git").exists():
            snap_dir = dest_dir / repo_dir.name
            if shared_core.export_git_head_subset(repo_dir, [src_rel], snap_dir, preferred_branch=pref_branch):
                src_dir = snap_dir / src_rel
                return src_dir if src_dir.is_dir() else None
            continue
        src_dir = repo_dir / src_rel
        if src_dir.is_dir():
            return src_dir
    return None


def _extract_report_py_exit_codes(report_py: Path) -> dict[str, int]:
    """Read Action's own verdict exit maps directly from report.py via AST (zero CLI/sibling dependency)."""
    if not report_py.is_file():
        return {}
    tree = ast.parse(_read_utf8(report_py), filename=str(report_py))
    out: dict[str, int] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        pairs: dict[str, int] = {}
        ok = True
        for idx_k, k in enumerate(node.keys):
            v = node.values[idx_k] if idx_k < len(node.values) else None
            if (
                isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and isinstance(v, ast.Constant)
                and type(v.value) is int
            ):
                pairs[k.value] = v.value
            else:
                ok = False
                break
        if not ok:
            continue
        key_set = frozenset(pairs.keys())
        for domain, expected_keys in _REPORT_EXIT_MAP_KEYS:
            if key_set == expected_keys:
                for verdict, code in pairs.items():
                    out[f"{domain}_{verdict}"] = code
    return out


def _with_cli_src(cli_src_override: Path | None, eff_parent: Path) -> tuple[bool, list[str], dict[str, Any]]:
    orig_sys_path = list(sys.path)
    saved_mods: dict[str, Any] = {}
    used_override = False
    if cli_src_override is not None and cli_src_override.is_dir():
        used_override = True
        for name in list(sys.modules):
            if name == "worldflux_cli" or name.startswith("worldflux_cli."):
                saved_mods[name] = sys.modules.pop(name)
        sys.path.insert(0, str(cli_src_override))
    return used_override, orig_sys_path, saved_mods


def _restore_cli_src(used_override: bool, orig_sys_path: list[str], saved_mods: dict[str, Any]) -> None:
    if used_override:
        sys.path[:] = orig_sys_path
        for name in list(sys.modules):
            if name == "worldflux_cli" or name.startswith("worldflux_cli."):
                sys.modules.pop(name, None)
        sys.modules.update(saved_mods)


def _load_cli_exits_for_action(
    root: Path,
    eff_parent: Path,
    cli_src_override: Path | None,
    shared_core: Any,
    *,
    siblings_from_head: bool = False,
    require_cli: bool = False,
) -> dict[str, int]:
    """Merge report.py AST exit maps with live shared_core.extract_cli_exit_codes when CLI is importable."""
    out = _extract_report_py_exit_codes(root / "report.py")
    used, orig_path, saved_mods = _with_cli_src(cli_src_override, eff_parent)
    try:
        try:
            import worldflux_cli.cli as _cli_check  # type: ignore[import-not-found]
        except ImportError:
            sib_src = eff_parent / "worldflux-cli" / "src"
            if siblings_from_head or not sib_src.is_dir():
                return out
            if not used:
                used = True
                for name in list(sys.modules):
                    if name == "worldflux_cli" or name.startswith("worldflux_cli."):
                        saved_mods[name] = sys.modules.pop(name)
                sys.path.insert(0, str(sib_src))
            try:
                import worldflux_cli.cli as _cli_check  # type: ignore[import-not-found]
            except ImportError:
                return out
        cli_file = getattr(_cli_check, "__file__", None)
        pkg_root = cli_src_override.parent if cli_src_override is not None else (
            Path(cli_file).resolve().parents[2] if cli_file else root
        )
        try:
            with _isolate_cli_probes():
                cli_codes = shared_core.extract_cli_exit_codes(pkg_root)
        except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            if require_cli:
                raise RuntimeError(f"CLI exit-code validation failed: {exc}") from exc
            print(f"WARNING: CLI exit-code probe failed ({exc}); using available exit maps", file=sys.stderr)
            # Preserve the AST fallback for standalone checkouts.
            try:
                from worldflux_cli import delivery as del_mod  # type: ignore[import-not-found]
                from worldflux_cli import lineage as lin_mod  # type: ignore[import-not-found]

                for k, v in (getattr(lin_mod, "EXITS", None) or {}).items():
                    if isinstance(k, str) and type(v) is int:
                        out[f"lineage_{k.upper()}"] = v
                for k, v in (getattr(del_mod, "EXIT", None) or {}).items():
                    if isinstance(k, str) and type(v) is int:
                        out[f"accept_{k.upper()}"] = v
            except ImportError:
                return out
        else:
            out.update(cli_codes)
        return out
    finally:
        _restore_cli_src(used, orig_path, saved_mods)


def _locate_mcap_parser(
    cli_src_override: Path | None,
    eff_parent: Path,
    *,
    siblings_from_head: bool,
) -> Path | None:
    if cli_src_override is not None:
        cand = cli_src_override / "worldflux_cli" / "mcap_parser.py"
        if cand.is_file():
            return cand
    if not siblings_from_head:
        sib_cand = eff_parent / "worldflux-cli" / "src" / "worldflux_cli" / "mcap_parser.py"
        if sib_cand.is_file():
            return sib_cand
    try:
        spec = importlib.util.find_spec("worldflux_cli.mcap_parser")
    except (ImportError, ValueError, AttributeError):
        return None
    if spec is not None and spec.origin and Path(spec.origin).is_file():
        return Path(spec.origin)
    return None


def _validate_readme_wflux_cmds(
    readme: str,
    root: Path,
    shared_core: Any,
    ignore_map: dict[int, set[str]],
    *,
    eff_parent: Path,
    require_cli: bool,
    cli_src_override: Path | None = None,
    siblings_from_head: bool = False,
) -> list[str]:
    """Validate README wflux snippets via vendored shared core."""
    used, orig_path, saved_mods = _with_cli_src(cli_src_override, eff_parent)
    try:
        try:
            import worldflux_cli  # type: ignore[import-not-found]
            from worldflux_cli.cli import build_parser  # type: ignore[import-not-found]
        except ImportError:
            sib_src = eff_parent / "worldflux-cli" / "src"
            if siblings_from_head or not sib_src.is_dir():
                msg = "worldflux_cli not importable and sibling worldflux-cli/src not found"
                if require_cli:
                    return [f"CLI validation unavailable: {msg}"]
                print(f"WARNING: {msg}; skipping wflux command validation", file=sys.stderr)
                return []
            if not used:
                used = True
                for name in list(sys.modules):
                    if name == "worldflux_cli" or name.startswith("worldflux_cli."):
                        saved_mods[name] = sys.modules.pop(name)
                sys.path.insert(0, str(sib_src))
            import worldflux_cli  # type: ignore[import-not-found]
            from worldflux_cli.cli import build_parser  # type: ignore[import-not-found]

        errors: list[str] = []
        ci_path = root / ".github/workflows/ci-example.yml"
        if ci_path.is_file():
            pin_match = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", shared_core.read_text(ci_path))
            if (
                pin_match
                and pin_match.group(1) != worldflux_cli.__version__
                and f"v{pin_match.group(1)}" not in readme
            ):
                errors.append(f"README.md: missing ci-example.yml pinned CLI version {pin_match.group(1)}")

        subcommands = shared_core.extract_subcommands(build_parser())
        for lineno, cmd, is_block in shared_core.extract_markdown_commands(readme):
            if shared_core._is_line_ignored(ignore_map, lineno, "command"):
                continue
            errors.extend(
                shared_core.validate_command_line("README.md", lineno, cmd, subcommands, strict_required=is_block)
            )
        return errors
    finally:
        _restore_cli_src(used, orig_path, saved_mods)


def _extract_hardware_choices(
    eff_parent: Path,
    *,
    cli_src_override: Path | None = None,
    siblings_from_head: bool = False,
) -> set[str] | None:
    used, orig_path, saved_mods = _with_cli_src(cli_src_override, eff_parent)
    try:
        try:
            from worldflux_cli.cli import build_parser  # type: ignore[import-not-found]
        except ImportError:
            sib_src = eff_parent / "worldflux-cli" / "src"
            if siblings_from_head or not sib_src.is_dir():
                return None
            if not used:
                used = True
                for name in list(sys.modules):
                    if name == "worldflux_cli" or name.startswith("worldflux_cli."):
                        saved_mods[name] = sys.modules.pop(name)
                sys.path.insert(0, str(sib_src))
            from worldflux_cli.cli import build_parser  # type: ignore[import-not-found]
        parser = build_parser()
        sub_act = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        sp = sub_act.choices.get("check-onnx-budget")
        if sp is None:
            return None
        act = sp._option_string_actions.get("--hardware")
        if act is None or act.choices is None:
            return None
        return {str(c) for c in act.choices}
    finally:
        _restore_cli_src(used, orig_path, saved_mods)


def _check_action_specific_truth(
    action_yml: Path,
    readme: str,
    root: Path,
    shared_core: Any,
    ignore_map: dict[int, set[str]],
    canonical_modes: list[str],
    *,
    eff_parent: Path,
    siblings_from_head: bool,
    preferred_branch: str | None,
) -> list[str]:
    """Check wrapper license, per-row min CLI, mode count, hz defaults, default range, wheels, and browser limit."""
    errors: list[str] = []
    lic_path = root / "LICENSE"
    if lic_path.is_file() and "MIT License" in shared_core.read_text(lic_path):
        link_plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", readme)
        if "MIT License" not in link_plain:
            errors.append("README.md: missing 'MIT License' disclosure matching LICENSE")
        if not re.search(r"This GitHub Action wrapper is licensed under (?:the )?MIT License\b", link_plain, re.IGNORECASE):
            errors.append("README.md: action wrapper license disclosure missing 'MIT License'")
        if re.search(
            r"This GitHub Action wrapper is licensed under (?:the )?(?:Apache[- ]2\.0|Apache License(?:,?\s*Version)?\s*2\.0|BUSL-1\.1|Business Source License)",
            link_plain,
            re.IGNORECASE,
        ):
            errors.append("README.md: action wrapper license contradicts MIT LICENSE")

    yml_text = shared_core.read_text(action_yml)
    table_m = re.search(r"## Supported Modes \(`inputs\.mode`\)\n(.*?)(?=\n## |\Z)", readme, re.DOTALL)
    table_text = table_m.group(1) if table_m else ""
    for m in re.finditer(r'echo "::error::([a-z0-9_-]+) requires worldflux-cli >=(\d+\.\d+\.\d+),<\d+\.\d+\.\d+"', yml_text):
        feat, min_cli = m.group(1), m.group(2)
        row_m = re.search(rf"^\|\s*`{re.escape(feat)}`.*$", table_text, re.MULTILINE)
        if row_m:
            if min_cli not in row_m.group(0):
                errors.append(
                    f"README.md: Supported Modes row `{feat}` missing minimum CLI version '{min_cli}' from action.yml"
                )
        elif feat == "input-contract":
            sec_m = re.search(r"## MCAP input contract[^\n]*\n(.*?)(?=\n## |\Z)", readme, re.DOTALL)
            if not sec_m or min_cli not in sec_m.group(1):
                errors.append(
                    f"README.md: MCAP input contract section missing minimum CLI version '{min_cli}' from action.yml"
                )
        elif min_cli not in readme:
            errors.append(f"README.md: missing minimum CLI version '{min_cli}' required for '{feat}' in action.yml")
        for pm in re.finditer(
            rf"Use\s+`mode:\s*{re.escape(feat)}`\s+with\s+CLI\s+(\d+\.\d+\.\d+)\s+or\s+(?:later|newer)\b",
            readme,
            re.IGNORECASE,
        ):
            if pm.group(1) != min_cli:
                ln = readme[: pm.start()].count("\n") + 1
                errors.append(
                    f"README.md:{ln}: prose for `mode: {feat}` claims CLI {pm.group(1)} or later, action.yml requires {min_cli}"
                )
        if feat == "lineage":
            lin_sec_m = re.search(r"## Check an approved lineage\n(.*?)(?=\n## |\Z)", readme, re.DOTALL)
            if lin_sec_m:
                base_ln = readme[: lin_sec_m.start()].count("\n") + 1
                for pm in re.finditer(r"Use\s+CLI\s+(\d+\.\d+\.\d+)\s+or\s+(?:later|newer)\b", lin_sec_m.group(1), re.IGNORECASE):
                    if pm.group(1) != min_cli:
                        ln = base_ln + lin_sec_m.group(1)[: pm.start()].count("\n")
                        errors.append(
                            f"README.md:{ln}: lineage section claims CLI {pm.group(1)} or newer, action.yml requires {min_cli}"
                        )

    case_m = re.search(r'case "\$WF_MODE" in(.*?)\n        esac', yml_text, re.DOTALL)
    if case_m:
        batch_m = re.search(r"^          batch\)\s*\n(.*?)\n\s+;;", case_m.group(1), re.DOTALL | re.MULTILINE)
        if batch_m:
            ip_m = re.search(r"\$\{WF_INPUTS_PATH:-\$\{cand:-([^}]+)\}\}", batch_m.group(1))
            batch_row_m = re.search(r"^\|\s*`batch`.*$", table_text, re.MULTILINE)
            if ip_m and batch_row_m and f"`{ip_m.group(1)}`" not in batch_row_m.group(0):
                errors.append(
                    f"README.md: Supported Modes row `batch` missing inputs-path default `{ip_m.group(1)}` from action.yml"
                )
    mode_hz_defaults = _extract_mode_hz_defaults(yml_text)
    for mode, hz_val in mode_hz_defaults.items():
        row_m = re.search(rf"^\|\s*`{re.escape(mode)}`.*$", table_text or readme, re.MULTILINE)
        if row_m and f"`{hz_val}`" not in row_m.group(0):
            errors.append(
                f"README.md: Supported Modes row `{mode}` missing hz default `{hz_val}` from action.yml"
            )
    if mode_hz_defaults:
        valid_hz = set(mode_hz_defaults.values())
        hz_def_re = re.compile(
            r"(?:`hz`|\bhz\b)\s+(?:defaults?\s+to|default(?:\s*[:=]\s*|\s+is\s+))\s*`?(\d+)`?"
            r"|\bdefault\s+`?hz`?\s*(?:is|[:=])\s*`?(\d+)`?",
            re.IGNORECASE,
        )
        for hm in hz_def_re.finditer(readme):
            claimed = hm.group(1) or hm.group(2)
            ln = readme[: hm.start()].count("\n") + 1
            if shared_core._is_line_ignored(ignore_map, ln, "limits"):
                continue
            line_lo = readme.rfind("\n", 0, hm.start()) + 1
            line_hi = readme.find("\n", hm.end())
            line = readme[line_lo : (len(readme) if line_hi < 0 else line_hi)]
            scoped = False
            for mode, hz_val in mode_hz_defaults.items():
                if re.search(rf"\b{re.escape(mode)}\b", line):
                    scoped = True
                    if claimed != hz_val:
                        errors.append(
                            f"README.md:{ln}: `hz` default for `{mode}` claims `{claimed}`, action.yml defaults to `{hz_val}`"
                        )
            if not scoped and claimed not in valid_hz:
                errors.append(
                    f"README.md:{ln}: `hz` default claims `{claimed}`, action.yml defaults are {sorted(valid_hz)}"
                )

    word_alt = "|".join(shared_core.WORD_TO_INT.keys())
    mode_cnt_re = re.compile(
        rf"\b(?:supports?|provides?|offers?|exposes?|includes?|has)\s+`?(\d+|{word_alt})`?\s+(?:(?:action|gate|execution|supported)\s+)?modes?\b"
        rf"|\b(\d+|{word_alt})\s+(?:action|gate|supported)\s+modes?\b",
        re.IGNORECASE,
    )
    expected_mode_count = len(canonical_modes)
    for mcm in mode_cnt_re.finditer(readme):
        tok = (mcm.group(1) or mcm.group(2)).lower()
        claimed_modes = int(tok) if tok.isdigit() else shared_core.WORD_TO_INT[tok]
        if claimed_modes != expected_mode_count:
            ln = readme[: mcm.start()].count("\n") + 1
            if not shared_core._is_line_ignored(ignore_map, ln, "limits"):
                errors.append(
                    f"README.md:{ln}: claims {claimed_modes} action modes, action.yml has {expected_mode_count}"
                )

    def_range_m = re.search(r"^\s*cli_requirement='worldflux-cli(>=[^']+)'\s*$", yml_text, re.MULTILINE)
    if def_range_m and def_range_m.group(1) not in readme:
        errors.append(
            f"README.md: missing default CLI version range '{def_range_m.group(1)}' from action.yml"
        )

    sib_cli = eff_parent / "worldflux-cli"
    ci_text = ""
    if sib_cli.is_dir():
        if siblings_from_head and (sib_cli / ".git").exists():
            with TemporaryDirectory() as td:
                if shared_core.export_git_head_subset(
                    sib_cli, [".github/workflows/ci.yml"], Path(td), preferred_branch=preferred_branch
                ):
                    ci_f = Path(td) / ".github/workflows/ci.yml"
                    if ci_f.is_file():
                        ci_text = shared_core.read_text(ci_f)
        elif (sib_cli / ".github/workflows/ci.yml").is_file():
            ci_text = shared_core.read_text(sib_cli / ".github/workflows/ci.yml")
    if ci_text:
        with TemporaryDirectory() as td:
            ci_tmp = Path(td) / "ci.yml"
            ci_tmp.write_text(ci_text, encoding="utf-8")
            wc = shared_core.extract_wheel_target_counts(ci_tmp)
        if wc is not None:
            errors.extend(shared_core.check_wheel_os_claims("README.md", readme, *wc))

    sib_data = eff_parent / "worldflux-data"
    wb_rel = "landing-page/app/audit/audit-workbench.tsx"
    wb_text = ""
    if sib_data.is_dir():
        if siblings_from_head and (sib_data / ".git").exists():
            with TemporaryDirectory() as td:
                if shared_core.export_git_head_subset(
                    sib_data, [wb_rel], Path(td), preferred_branch=preferred_branch
                ):
                    wb_f = Path(td) / wb_rel
                    if wb_f.is_file():
                        wb_text = shared_core.read_text(wb_f)
        elif (sib_data / wb_rel).is_file():
            wb_text = shared_core.read_text(sib_data / wb_rel)
    if wb_text:
        wb_m = re.search(r"MAX_BROWSER_ROLLOUT_BYTES\s*=\s*(\d+)\s*\*\s*1024\s*\*\s*1024", wb_text)
        if wb_m:
            errors.extend(shared_core.check_browser_limit_claims("README.md", readme, int(wb_m.group(1))))
    return errors


def _run_checks_with_core(
    root: Path,
    errors: list[str],
    *,
    shared_core: Any,
    cli_src_override: Path | None,
    eff_parent: Path,
    check_siblings: bool,
    require_siblings: bool,
    siblings_from_head: bool,
    sibling_branch: str | None,
    require_cli: bool,
    git_root: Path | None,
    git_ref: str | None,
    require_git_tags: bool,
) -> tuple[list[str], int, int]:
    action_yml = root / "action.yml"
    readme_path = root / "README.md"
    readme = _read_utf8(readme_path)
    ignore_map, _ = shared_core.parse_ignore_directives(readme)
    errors.extend(shared_core.check_ignore_directives("README.md", readme))

    modes, mode_desc, err_line, outputs, install_inputs, all_inputs, defaults = parse_action_yml(action_yml)
    mode_required = derive_mode_required_inputs(action_yml, root / "lineage.sh")
    canonical_modes = [m for m in modes if m != "audit-gate"]
    all_modes_set = set(modes)
    all_inputs_set = set(all_inputs)
    all_outputs_set = set(outputs)

    # 1. action.yml internal consistency.
    for mode in canonical_modes:
        if f"`{mode}`" not in mode_desc:
            errors.append(f"action.yml: inputs.mode.description missing `{mode}`")
        if re.search(rf"\b{re.escape(mode)}\b", err_line) is None:
            errors.append(f"action.yml: unsupported-mode error missing '{mode}'")

    # 2. README Supported Modes table matches canonical modes and derived required inputs bidirectionally.
    table_m = re.search(r"## Supported Modes \(`inputs\.mode`\)\n(.*?)(?=\n## |\Z)", readme, re.DOTALL)
    if not table_m:
        errors.append("README.md: missing '## Supported Modes (`inputs.mode`)' section")
    else:
        table_text = table_m.group(1)
        listed_modes = re.findall(r"^\|\s*`([a-z0-9_-]+)`", table_text, re.MULTILINE)
        for mode in canonical_modes:
            if mode not in listed_modes:
                errors.append(f"README.md Supported Modes table missing mode `{mode}`")
        for listed in listed_modes:
            if listed not in all_modes_set:
                errors.append(f"README.md Supported Modes table lists unknown/fake mode `{listed}`")
        for row_line in table_text.splitlines():
            if not row_line.startswith("| `"):
                continue
            cols = row_line.split("|")
            if len(cols) >= 3:
                row_mode_m = re.search(r"`([a-z0-9_-]+)`", cols[1])
                row_mode = row_mode_m.group(1) if row_mode_m else ""
                doc_inputs = set(re.findall(r"`([a-z][a-z0-9_-]*)`", cols[2]))
                for tok in sorted(doc_inputs):
                    if tok not in all_inputs_set:
                        errors.append(f"README.md Supported Modes table references unknown input `{tok}`")
                for group in mode_required.get(row_mode, ()):
                    if not any(g in doc_inputs for g in group):
                        label = " or ".join(f"`{g}`" for g in group)
                        errors.append(
                            f"README.md Supported Modes table row `{row_mode}` missing required input {label} from action.yml"
                        )

    # 3. README Outputs section covers every output key and contains no fake output names.
    out_m = re.search(r"## Outputs\n(.*?)(?=\n---|\n## |\Z)", readme, re.DOTALL)
    if not out_m:
        errors.append("README.md: missing '## Outputs' section")
    else:
        out_text = out_m.group(1).strip()
        for key in outputs:
            if f"`{key}`" not in out_text:
                errors.append(f"README.md Outputs section missing `{key}`")
        first_sentence = out_text.split(".", 1)[0]
        for tok in re.findall(r"`([a-z][a-z0-9_-]*)`", first_sentence):
            if tok not in all_outputs_set:
                errors.append(f"README.md Outputs section lists unknown/fake output `{tok}`")
        for tok in re.findall(r"`([a-z][a-z0-9_-]*)`", out_text):
            if tok not in all_outputs_set and tok not in all_inputs_set:
                errors.append(f"README.md Outputs section lists unknown token `{tok}`")

    # 4. README inputs, defaults, YAML snippets, and full-README action tag pins.
    for inp in all_inputs:
        if inp not in readme:
            errors.append(f"README.md: missing input documentation for `{inp}`")
    for inp in install_inputs:
        if inp not in readme:
            errors.append(f"README.md: missing install input documentation for `{inp}`")
    opt_m = re.search(r"## Optional Inputs[^\n]*\n(.*?)(?=\n## |\Z)", readme, re.DOTALL)
    opt_text = opt_m.group(1) if opt_m else ""
    for inp in install_inputs:
        if f"`{inp}`" not in opt_text and f"`{inp}:" not in opt_text:
            errors.append(f"README.md Optional Inputs section missing install input `{inp}`")
    if opt_m:
        for line in opt_text.splitlines():
            if not line.startswith("- `"):
                continue
            kv_m = re.match(r"^-\s+`([a-z][a-z0-9_-]*):\s*[^`]+`", line)
            if kv_m:
                if kv_m.group(1) not in all_inputs_set:
                    errors.append(f"README.md Optional Inputs documents removed/unknown input `{kv_m.group(1)}`")
                continue
            head_part = line.split(":", 1)[0]
            for tok in re.findall(r"`([a-z][a-z0-9_-]*)`", head_part):
                if tok not in all_inputs_set:
                    errors.append(f"README.md Optional Inputs documents removed/unknown input `{tok}`")

    errors.extend(_check_documented_defaults(readme, defaults, ignore_map, shared_core))
    hw_choices = _extract_hardware_choices(
        eff_parent, cli_src_override=cli_src_override, siblings_from_head=siblings_from_head
    )
    errors.extend(
        _validate_yaml_and_pins(
            readme,
            root,
            all_modes_set,
            all_inputs_set,
            all_outputs_set,
            mode_required,
            shared_core,
            ignore_map,
            hardware_choices=hw_choices,
            git_root=git_root,
            git_ref=git_ref,
            require_git_tags=require_git_tags,
        )
    )

    # 5. License, honesty, mode/hz/wheel/browser checks, hardware/fail-on/prose refs.
    for req in ("BUSL-1.1", "OSI-approved", "base.sha"):
        if req not in readme:
            errors.append(f"README.md: missing {req!r}")
    errors.extend(shared_core.check_license_accuracy("README.md", readme))
    errors.extend(shared_core.check_honesty_and_privacy("README.md", readme))
    errors.extend(
        _check_action_specific_truth(
            action_yml,
            readme,
            root,
            shared_core,
            ignore_map,
            canonical_modes,
            eff_parent=eff_parent,
            siblings_from_head=siblings_from_head,
            preferred_branch=sibling_branch or shared_core.current_git_branch(root),
        )
    )
    if "http://worldflux.ai" in readme:
        errors.append("README.md: contains insecure http://worldflux.ai")

    yml_raw = shared_core.read_text(action_yml)
    if not hw_choices:
        hw_desc_m = re.search(r"hardware:\s*\n\s*description:\s*'[^']*\(([^)]+)\)", yml_raw)
        if hw_desc_m:
            hw_choices = {item.strip() for item in hw_desc_m.group(1).split(",") if item.strip()}
    if hw_choices and table_m:
        onnx_row_m = re.search(r"^\|\s*`onnx-budget`.*$", table_m.group(1), re.MULTILINE)
        if onnx_row_m:
            hw_seg_m = re.search(r"`hardware`:\s*(`[^`]+`(?:\s*/\s*`[^`]+`)*)", onnx_row_m.group(0))
            if not hw_seg_m:
                errors.append("README.md: Supported Modes row `onnx-budget` missing `hardware` choice list")
            else:
                doc_hw = set(re.findall(r"`([a-z0-9-]+)`", hw_seg_m.group(1)))
                for missing_hw in sorted(hw_choices - doc_hw):
                    errors.append(f"README.md: onnx-budget row missing hardware choice `{missing_hw}`")
                for extra_hw in sorted(doc_hw - hw_choices):
                    errors.append(f"README.md: onnx-budget row lists unknown hardware choice `{extra_hw}`")

    vc_case_m = re.search(r"^          verify-conversion\)\s*\n(.*?)\n\s+;;", yml_raw, re.DOTALL | re.MULTILINE)
    if vc_case_m:
        vc_def_m = re.search(
            r'WF_FAIL_ON"\s*!=\s*([a-z0-9_-]+)\s*\]\s*&&\s*\[\s*"\$WF_FAIL_ON"\s*!=\s*([a-z0-9_-]+)',
            vc_case_m.group(1),
        )
        if vc_def_m:
            vc_allowed = {vc_def_m.group(1), vc_def_m.group(2)} - {"none"}
            if len(vc_allowed) == 1:
                expected_vc_def = next(iter(vc_allowed))
                vc_sec_m = re.search(r"##[^\n]*verify-conversion[^\n]*\n(.*?)(?=\n## |\Z)", readme, re.DOTALL | re.IGNORECASE)
                vc_txt = vc_sec_m.group(1) if vc_sec_m else readme
                def_doc_m = re.search(r"The default is `([a-z0-9_-]+)`\.", vc_txt)
                if not def_doc_m:
                    errors.append(f"README.md: verify-conversion section missing default fail-on `{expected_vc_def}`")
                elif def_doc_m.group(1) != expected_vc_def:
                    errors.append(
                        f"README.md: verify-conversion default fail-on claims `{def_doc_m.group(1)}`, action.yml expects `{expected_vc_def}`"
                    )

    non_fence_readme = re.sub(r"(?:```|~~~).*?(?:```|~~~)", lambda fm: "\n" * fm.group(0).count("\n"), readme, flags=re.DOTALL)
    for pm in re.finditer(r"`mode\s*[:=]\s*([a-z0-9_-]+)`", non_fence_readme):
        if pm.group(1) not in all_modes_set:
            ln = non_fence_readme[: pm.start()].count("\n") + 1
            if not shared_core._is_line_ignored(ignore_map, ln, "command"):
                errors.append(f"README.md:{ln}: prose references unknown action mode `{pm.group(1)}`")
    for om in re.finditer(r"(?:steps\.[A-Za-z0-9_-]+\.outputs\.|`outputs\.)([a-z][a-z0-9_-]*)", non_fence_readme):
        if om.group(1) not in all_outputs_set:
            ln = non_fence_readme[: om.start()].count("\n") + 1
            if not shared_core._is_line_ignored(ignore_map, ln, "command"):
                errors.append(f"README.md:{ln}: prose references unknown action output `{om.group(1)}`")

    ci_path = root / ".github/workflows/ci-example.yml"
    errors.extend(shared_core.check_action_version_ranges(action_yml, readme_path=readme_path, ci_yml_path=ci_path))
    cli_exits = _load_cli_exits_for_action(
        root, eff_parent, cli_src_override, shared_core, siblings_from_head=siblings_from_head, require_cli=require_cli
    )
    if cli_exits:
        for key, code in sorted(_extract_report_py_exit_codes(root / "report.py").items()):
            if cli_exits.get(key) != code:
                errors.append(f"report.py: {key} exit code {code} disagrees with CLI {cli_exits.get(key)}")
        errors.extend(shared_core.check_exit_code_claims("README.md", readme, cli_exits))

    allowed_min_versions = set(
        re.findall(r'echo "::error::[a-z0-9_-]+ requires worldflux-cli >=(\d+\.\d+\.\d+),<\d+\.\d+\.\d+"', yml_raw)
    )
    expected_cli: str | None = None
    if ci_path.is_file():
        pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", shared_core.read_text(ci_path))
        if not pin_m:
            errors.append(".github/workflows/ci-example.yml: missing worldflux-cli==X.Y.Z pin")
        else:
            expected_cli = pin_m.group(1)
            if f"v{expected_cli}" not in readme:
                errors.append(f"README.md: missing pinned CLI version v{expected_cli} from ci-example.yml")
            lic_sec_m = re.search(r"### Licensing\n(.*?)(?=\n### |\n## |\Z)", readme, re.DOTALL)
            lic_plain = re.sub(r"\*\*|__|`" , "", lic_sec_m.group(1) if lic_sec_m else "")
            if not re.search(rf"BUSL-1\.1[^\n|]{{0,40}}worldflux-cli=={re.escape(expected_cli)}\b", lic_plain):
                errors.append(
                    f"README.md: Licensing section must pair 'BUSL-1.1' with current 'worldflux-cli=={expected_cli}'"
                )
            errors.extend(
                shared_core.check_stale_cli_versions(
                    "README.md",
                    readme,
                    expected_cli,
                    allowed_min_versions=allowed_min_versions,
                    strict_all_versions=True,
                )
            )

    mcap_parser = _locate_mcap_parser(cli_src_override, eff_parent, siblings_from_head=siblings_from_head)
    if mcap_parser is not None:
        errors.extend(
            shared_core.check_cdr_and_limits(
                "README.md",
                readme,
                shared_core.extract_cdr_schemas(mcap_parser),
                shared_core.extract_mcap_limits(mcap_parser),
                check_unknown_schemas=True,
                current_version=expected_cli,
            )
        )
        proto_pkg_root = (
            cli_src_override.parent
            if cli_src_override is not None
            else (
                mcap_parser.parents[2]
                if len(mcap_parser.parents) > 2
                and (mcap_parser.parents[2] / "src/worldflux_cli/delivery.py").is_file()
                else root
            )
        )
        try:
            proto_limits = shared_core.extract_protocol_limits(proto_pkg_root)
        except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError) as exc:
            msg = f"could not verify CLI protocol limits: {exc}"
            if require_cli:
                errors.append(msg)
            else:
                print(f"WARNING: {msg}", file=sys.stderr)
            proto_limits = {}
        if proto_limits:
            errors.extend(shared_core.check_protocol_limits("README.md", readme, proto_limits))

    errors.extend(shared_core.check_relative_links(readme_path, root))
    errors.extend(
        _validate_readme_wflux_cmds(
            readme,
            root,
            shared_core,
            ignore_map,
            eff_parent=eff_parent,
            require_cli=require_cli,
            cli_src_override=cli_src_override,
            siblings_from_head=siblings_from_head,
        )
    )

    # 6. Optional sibling parity against worldflux-data/integrations/github-safety-action and shared module.
    if check_siblings or require_siblings:
        sib_repo = eff_parent / "worldflux-data"
        mono_action = sib_repo / "integrations" / "github-safety-action"
        if not mono_action.is_dir():
            msg = f"sibling repo not found at {mono_action}"
            if require_siblings:
                errors.append(f"sibling parity: {msg}")
            else:
                print(f"WARNING: {msg}; skipping sibling parity", file=sys.stderr)
        else:
            with TemporaryDirectory() as td:
                compare_repo_root = sib_repo
                if siblings_from_head and (sib_repo / ".git").exists():
                    export_dir = Path(td) / "mono_head"
                    if shared_core.export_git_head_subset(
                        sib_repo,
                        [
                            "integrations/github-safety-action",
                            "packages/worldflux-cli/scripts/verify_doc_truth.py",
                        ],
                        export_dir,
                        preferred_branch=sibling_branch or shared_core.current_git_branch(root),
                    ):
                        compare_repo_root = export_dir
                    else:
                        errors.append("sibling parity: could not export committed worldflux-data action")
                        return errors, len(canonical_modes), len(outputs)
                compare_mono = compare_repo_root / "integrations" / "github-safety-action"
                for fname in ("action.yml", "report.py", "lineage.sh"):
                    here_f = root / fname
                    mono_f = compare_mono / fname
                    if here_f.is_file() and mono_f.is_file():
                        if shared_core.sha256_file(here_f) != shared_core.sha256_file(mono_f):
                            errors.append(f"sibling parity: {fname} mismatch with worldflux-data")
                    elif here_f.is_file() != mono_f.is_file():
                        errors.append(
                            f"sibling parity: {fname} presence mismatch (action={here_f.is_file()}, mono={mono_f.is_file()})"
                        )
                mono_shared = compare_repo_root / "packages/worldflux-cli/scripts/verify_doc_truth.py"
                here_shared = root / "scripts/_verify_doc_truth_shared.py"
                if mono_shared.is_file():
                    if not here_shared.is_file():
                        errors.append("sibling parity: missing scripts/_verify_doc_truth_shared.py")
                    elif shared_core.sha256_file(here_shared) != shared_core.sha256_file(mono_shared):
                        errors.append(
                            "sibling parity: scripts/_verify_doc_truth_shared.py mismatch with "
                            "worldflux-data/packages/worldflux-cli/scripts/verify_doc_truth.py"
                        )
                mono_modes, mono_desc, mono_err, mono_outputs, mono_installs, _mi, _md = parse_action_yml(
                    compare_mono / "action.yml"
                )
                if set(modes) != set(mono_modes):
                    errors.append(f"sibling parity: mode mismatch action={sorted(modes)} mono={sorted(mono_modes)}")
                if mode_desc != mono_desc:
                    errors.append("sibling parity: inputs.mode.description mismatch")
                if err_line != mono_err:
                    errors.append("sibling parity: unsupported-mode error line mismatch")
                if outputs != mono_outputs:
                    errors.append(f"sibling parity: outputs mismatch action={outputs} mono={mono_outputs}")
                if install_inputs != mono_installs:
                    errors.append(f"sibling parity: install-* inputs mismatch action={install_inputs} mono={mono_installs}")

    return errors, len(canonical_modes), len(outputs)


def run_checks(
    root: Path,
    *,
    check_siblings: bool = False,
    siblings_parent: Path | None = None,
    require_siblings: bool = False,
    siblings_from_head: bool = False,
    sibling_branch: str | None = None,
    require_cli: bool = False,
    git_root: Path | None = None,
    git_ref: str | None = None,
    require_git_tags: bool = False,
) -> tuple[list[str], int, int]:
    try:
        shared_core = _load_vendored_shared_core(root)
    except FileNotFoundError as exc:
        return [str(exc)], 0, 0
    eff_parent = shared_core.resolve_siblings_parent(root, siblings_parent)
    errors: list[str] = []
    with TemporaryDirectory() as sib_snap_td:
        cli_src_override = _resolve_cli_src_snapshot(
            root,
            eff_parent,
            Path(sib_snap_td),
            shared_core,
            siblings_from_head=siblings_from_head,
            sibling_branch=sibling_branch,
        )
        return _run_checks_with_core(
            root,
            errors,
            shared_core=shared_core,
            cli_src_override=cli_src_override,
            eff_parent=eff_parent,
            check_siblings=check_siblings,
            require_siblings=require_siblings,
            siblings_from_head=siblings_from_head,
            sibling_branch=sibling_branch,
            require_cli=require_cli,
            git_root=git_root,
            git_ref=git_ref,
            require_git_tags=require_git_tags,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify safety-gate-action docs against action.yml.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Action repository root")
    parser.add_argument("--check-siblings", action="store_true", help="Compare against sibling worldflux-data action")
    parser.add_argument("--siblings-parent", type=Path, default=None, help="Parent directory containing sibling repos")
    parser.add_argument("--require-siblings", action="store_true", help="Fail if sibling repo is absent")
    parser.add_argument("--siblings-from-head", action="store_true", help="Compare against sibling repo committed HEAD")
    parser.add_argument("--sibling-branch", type=str, default=None, help="Preferred sibling branch ref (for coordinated pre-push)")
    parser.add_argument("--require-cli", action="store_true", help="Fail if worldflux_cli cannot be imported")
    parser.add_argument("--git-root", type=Path, default=None, help="Git repository root for reading release tags")
    parser.add_argument("--git-ref", type=str, default=None, help="Git commit/ref being checked (for pre-push)")
    parser.add_argument("--require-git-tags", action="store_true", help="Fail if git tags cannot be resolved")
    args = parser.parse_args(argv)

    try:
        errors, mode_count, output_count = run_checks(
            args.root.resolve(),
            check_siblings=args.check_siblings,
            siblings_parent=args.siblings_parent.resolve() if args.siblings_parent else None,
            require_siblings=args.require_siblings,
            siblings_from_head=args.siblings_from_head,
            sibling_branch=args.sibling_branch or None,
            require_cli=args.require_cli,
            git_root=args.git_root.resolve() if args.git_root else None,
            git_ref=args.git_ref,
            require_git_tags=args.require_git_tags,
        )
    except (OSError, ValueError, SyntaxError, ImportError, RuntimeError, subprocess.SubprocessError) as exc:
        errors = [str(exc)]
    if errors:
        print("verify_doc_truth: FAILED", file=sys.stderr)
        for err in errors:
            message = " ".join(err.splitlines())
            print(f"  - {message}", file=sys.stderr)
        return 1
    print(f"verify_doc_truth: PASSED ({mode_count} action modes, {output_count} outputs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
