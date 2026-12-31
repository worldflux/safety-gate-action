"""Documentation truth, security hygiene, and CLI parity checks for safety-gate-action."""

from __future__ import annotations

import argparse
import re
import shlex
from pathlib import Path
from typing import Any

import worldflux_cli
from worldflux_cli.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git_init(repo: Path) -> None:
    import subprocess as _sp

    _sp.run(["git", "-c", "core.fsmonitor=false", "init", "-q", "-b", "main"], cwd=repo, check=True)
    _sp.run(["git", "-c", "core.fsmonitor=false", "config", "core.fsmonitor", "false"], cwd=repo, check=True)

BANNED_OVERCLAIMS = [
    ("no false green", re.compile(r"\bno\s+false\s+greens?\b", re.IGNORECASE)),
    ("zero false green", re.compile(r"\bzero\s+false\s+greens?\b", re.IGNORECASE)),
    ("synthetic timestamps", re.compile(r"(?<!_)\bsynthetic\s+timestamps?\b", re.IGNORECASE)),
]
_OVERCLAIM_NEGATION_RE = re.compile(
    r"\b(?:not|never|no|cannot|can't|won't|don't|doesn't|does\s+not|do\s+not|will\s+not|neither|nor)\s+(?:[a-z]+\s+){0,2}$",
    re.IGNORECASE,
)

RAW_LOG_EMAIL_RE = re.compile(
    r"(?<!don't )(?<!do not )(?<!never )"
    r"(?:email|send|attach)\s+(?:us\s+)?(?:your\s+|a\s+)?raw\s+"
    r"(?:\.mcap|\.bag|\.db3|rosbag)",
    re.IGNORECASE,
)

SHELL_BREAK_TOKENS = {"|", "||", "&&", ";", ">", ">>", "<", "2>&1", "1>&2"}


def test_readme_license_security_and_honesty() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "BUSL-1.1" in readme
    assert "OSI-approved" in readme
    assert "base.sha" in readme, "README.md must show isolated base.sha checkout for PRs"
    assert "http://worldflux.ai" not in readme

    for label, pat in BANNED_OVERCLAIMS:
        for hit in pat.finditer(readme):
            if _OVERCLAIM_NEGATION_RE.search(readme[max(0, hit.start() - 36) : hit.start()]):
                continue
            raise AssertionError(f"README.md violates '{label}': {hit.group(0)!r}")
    raw_hit = RAW_LOG_EMAIL_RE.search(readme)
    assert raw_hit is None, f"README.md contradicts 0-bytes-uploaded: {raw_hit.group(0)!r}"


def test_ci_example_matches_installed_cli_version() -> None:
    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci-example.yml").read_text(encoding="utf-8")
    ver = worldflux_cli.__version__
    assert f"worldflux-cli=={ver}" in ci_yml, (
        f"ci-example.yml must pin installed worldflux-cli=={ver}"
    )


def test_readme_wflux_commands_match_live_parser() -> None:
    parser = build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    subcommands: dict[str, set[str]] = {}
    for name, sp in sub_action.choices.items():
        opts = {"-h", "--help"}
        for act in sp._actions:
            opts.update(act.option_strings)
        subcommands[name] = opts

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    errors: list[str] = []
    for lineno, line in enumerate(readme.splitlines(), start=1):
        for m in re.finditer(r"`([^`\n]+)`", line):
            snippet = m.group(1).strip()
            if not re.match(r"^(?:uvx\s+.*?\s+)?wflux\s+", snippet):
                continue
            try:
                tokens = shlex.split(snippet, comments=True)
            except ValueError:
                tokens = snippet.split()
            for idx, tok in enumerate(tokens):
                if tok != "wflux" or idx + 1 >= len(tokens):
                    continue
                head = tokens[idx + 1]
                if head in ("--version", "-V", "--help", "-h") or head.startswith("<") or head.endswith(":") or head.isupper():
                    continue
                if head not in subcommands:
                    errors.append(f"L{lineno}: unknown subcommand 'wflux {head}' in {snippet!r}")
                    continue
                j = idx + 2
                while j < len(tokens) and tokens[j] not in SHELL_BREAK_TOKENS:
                    arg = tokens[j]
                    if arg.startswith("-") and arg != "-":
                        flag = arg.split("=", 1)[0]
                        if flag not in subcommands[head]:
                            errors.append(f"L{lineno}: unknown flag '{flag}' for 'wflux {head}' in {snippet!r}")
                    j += 1

    assert not errors, "README.md CLI violations:\n  - " + "\n  - ".join(errors)


def _live_action_truth() -> dict[str, Any]:
    import importlib.util

    spec = importlib.util.spec_from_file_location("wf_action_truth", REPO_ROOT / "scripts" / "verify_doc_truth.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    modes, _desc, _err, outputs, _installs, _inputs, _defaults = mod.parse_action_yml(REPO_ROOT / "action.yml")
    canonical_modes = [m for m in modes if m != "audit-gate"]
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    pin_m = re.search(r"uses:\s*worldflux/safety-gate-action@(v\d+\.\d+\.\d+)\b", readme_text)
    assert pin_m is not None
    live_tag = pin_m.group(1)
    maj, min_, pat = (int(x) for x in live_tag[1:].split("."))
    if min_ >= 1:
        stale_tag = f"v{maj}.{max(0, min_ - 3)}.0"
        if stale_tag == live_tag:
            stale_tag = f"v{maj}.{min_ - 1}.0"
    elif pat >= 1:
        stale_tag = f"v{maj}.0.{pat - 1}"
    elif maj >= 3:
        stale_tag = f"v{maj - 1}.0.0"
    else:
        stale_tag = f"v{maj}.0.0"
    next_tag_1 = f"v{maj}.{min_ + 1}.0"
    next_tag_bad = f"v{maj}.{min_ + 1}.1"
    next_tag_2 = f"v{maj}.{min_ + 2}.0"
    return {
        "mode_count": len(canonical_modes),
        "output_count": len(outputs),
        "live_tag": live_tag,
        "stale_tag": stale_tag,
        "next_tag_1": next_tag_1,
        "next_tag_bad": next_tag_bad,
        "next_tag_2": next_tag_2,
    }


def test_action_modes_outputs_and_harness_truth(tmp_path: Path) -> None:
    """Verify action.yml modes/outputs/defaults/YAML/CLI parity and fail-closed drift detection."""
    import shutil
    import subprocess
    import sys

    truth = _live_action_truth()
    live_tag = truth["live_tag"]
    stale_tag = truth["stale_tag"]
    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ok = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--require-cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr or ok.stdout
    assert f"{truth['mode_count']} action modes, {truth['output_count']} outputs" in ok.stdout

    fake = tmp_path / "action"
    (fake / ".github" / "workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github" / "workflows" / "ci-example.yml", fake / ".github" / "workflows" / "ci-example.yml")
    bad_yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8").replace(
        "Expected one of: audit, accept, lineage, verify-conversion, diff, batch, gate, mod-gate, onnx-budget, curate, chunk-audit, sim-check",
        "Expected one of: audit, diff",
    )
    (fake / "action.yml").write_text(bad_yml, encoding="utf-8")
    bad_readme = (
        (REPO_ROOT / "README.md")
        .read_text(encoding="utf-8")
        .replace("| `lineage` |", "| `bogus-mode` |")
        .replace("`lineage-evidence`,", "`bogus-req-input`,")
        .replace("`input_contract_sha256`, ", "`fake_output_name`, ")
        .replace(f"uses: worldflux/safety-gate-action@{live_tag}\n  id: checked", f"uses: worldflux/safety-gate-action@{stale_tag}\n  id: checked")
        .replace("install-video: 'true'", "install-video: 'yes'\n    bogus-yaml-input: '1'")
        .replace("mode: accept", "mode: fake-yaml-mode")
        .replace("steps.comparison.outputs.verdict", "steps.comparison.outputs.bogus_output")
        .replace("IQR outlier multiplier for `curate` mode (default `1.5`).", "IQR outlier multiplier for `curate` mode (default `9.9`).")
    )
    bad_readme += (
        "\nworldflux-cli is licensed under Apache-2.0.\n"
        "```yaml\n- uses: worldflux/safety-gate-action@v9.9.9\n  with:\n    mode: diff\n    candidate: ./c.mcap\n```\n"
        "```sh\nwflux diff a b --not-a-real-flag\nwflux diff a b --fail-on nonsense\nwflux diff ... --help\n```\n"
        "~~~sh\nwflux diff a b --bad-tilde\n~~~\n"
    )
    (fake / "README.md").write_text(bad_readme, encoding="utf-8")
    import subprocess as _sp

    _git_init(fake)
    _sp.run(["git", "config", "user.email", "test@example.com"], cwd=fake, check=True)
    _sp.run(["git", "config", "user.name", "Test"], cwd=fake, check=True)
    _sp.run(["git", "add", "."], cwd=fake, check=True)
    _sp.run(["git", "commit", "-q", "-m", "init"], cwd=fake, check=True)
    _sp.run(["git", "tag", live_tag], cwd=fake, check=True)
    bad = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(fake),
            "--git-root", str(fake),
            "--siblings-parent", str(tmp_path / "no-siblings"),
            "--require-cli",
            "--require-git-tags",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 1
    assert "unsupported-mode error missing 'lineage'" in bad.stderr
    assert "Supported Modes table missing mode `lineage`" in bad.stderr
    assert "lists unknown/fake mode `bogus-mode`" in bad.stderr
    assert "references unknown input `bogus-req-input`" in bad.stderr
    assert "Outputs section missing `input_contract_sha256`" in bad.stderr
    assert "Outputs section lists unknown/fake output `fake_output_name`" in bad.stderr
    assert "documents `k-iqr` default `9.9`, action.yml default is `1.5`" in bad.stderr
    assert "YAML references unknown action output 'bogus_output'" in bad.stderr
    assert "YAML step mode 'diff' missing required input 'baseline'" in bad.stderr
    assert "implausible future action pin '@v9.9.9'" in bad.stderr
    assert "unqualified Apache-2.0 claim 'worldflux-cli is licensed under Apache-2.0'" in bad.stderr
    assert "YAML snippet uses unknown action input 'bogus-yaml-input'" in bad.stderr
    assert f"stale action pin '@{stale_tag}' (< reachable release tag '@{live_tag}')" in bad.stderr
    assert "invalid boolean value \"'yes'\" for 'install-video'" in bad.stderr
    assert "YAML snippet uses unknown action mode 'fake-yaml-mode'" in bad.stderr
    assert "unknown flag '--not-a-real-flag'" in bad.stderr or "unrecognized arguments: --not-a-real-flag" in bad.stderr
    assert "invalid value 'nonsense' for '--fail-on'" in bad.stderr or "invalid choice: 'nonsense'" in bad.stderr
    assert "unknown flag '--bad-tilde'" in bad.stderr or "unrecognized arguments: --bad-tilde" in bad.stderr

    standalone_ok = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(REPO_ROOT),
            "--siblings-parent", str(tmp_path / "empty"),
            "--require-cli",
            "--require-git-tags",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert standalone_ok.returncode == 0, standalone_ok.stderr or standalone_ok.stdout
    standalone_bad = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(fake),
            "--git-root", str(fake),
            "--siblings-parent", str(tmp_path / "empty"),
            "--require-cli",
            "--require-git-tags",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert standalone_bad.returncode == 1
    assert "unknown flag '--not-a-real-flag'" in standalone_bad.stderr or "unrecognized arguments: --not-a-real-flag" in standalone_bad.stderr
    assert "unknown flag '--bad-tilde'" in standalone_bad.stderr or "unrecognized arguments: --bad-tilde" in standalone_bad.stderr

    no_git_dir = tmp_path / "no_git"
    shutil.copytree(REPO_ROOT, no_git_dir, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    tag_warn = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(no_git_dir), "--require-cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tag_warn.returncode == 0
    assert "WARNING: no git tags found" in tag_warn.stderr
    tag_fail = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(no_git_dir), "--require-cli", "--require-git-tags"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tag_fail.returncode == 1
    assert "git tags unavailable" in tag_fail.stderr

    sib_warn = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(REPO_ROOT),
            "--check-siblings", "--siblings-parent", str(tmp_path / "empty"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sib_warn.returncode == 0
    assert "WARNING:" in sib_warn.stderr
    sib_fail = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(REPO_ROOT),
            "--require-siblings", "--siblings-parent", str(tmp_path / "empty"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sib_fail.returncode == 1


def test_hooks_check_staged_index_tags_and_non_head_push(tmp_path: Path) -> None:
    """Ensure pre-commit/pre-push enforce staged index, dynamic git tags, non-HEAD refs, and sibling HEAD isolation."""
    import shutil
    import subprocess

    truth = _live_action_truth()
    live_tag = truth["live_tag"]
    next_tag_1 = truth["next_tag_1"]
    next_tag_bad = truth["next_tag_bad"]
    next_tag_2 = truth["next_tag_2"]

    parent = tmp_path / "ws"
    repo = parent / "safety-gate-action"
    sib_data = parent / "worldflux-data"
    remote = tmp_path / "remote.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    shutil.copyfile(REPO_ROOT / "action.yml", (sib_data / "integrations/github-safety-action").mkdir(parents=True) or sib_data / "integrations/github-safety-action/action.yml")
    shutil.copyfile(REPO_ROOT / "report.py", sib_data / "integrations/github-safety-action/report.py")
    shutil.copyfile(REPO_ROOT / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh")
    _git_init(sib_data)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=sib_data, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=sib_data, check=True)
    subprocess.run(["git", "add", "."], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "clean sibling"], cwd=sib_data, check=True)
    # Leave uncommitted edit in sibling worktree; pre-push must ignore it via --siblings-from-head.
    (sib_data / "integrations/github-safety-action/lineage.sh").write_text("# dirty\n", encoding="utf-8")

    _git_init(repo)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", live_tag], cwd=repo, check=True)

    readme = repo / "README.md"
    clean_text = readme.read_text(encoding="utf-8")
    readme.write_text(clean_text.replace("install-video: 'true'", "install-video: 'yes'"), encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    readme.write_text(clean_text, encoding="utf-8")

    proc = subprocess.run([str(repo / ".githooks" / "pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "invalid boolean value" in proc.stderr

    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "-b", "bad"], cwd=repo, check=True)
    readme.write_text(clean_text.replace("install-video: 'true'", "install-video: 'yes'"), encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "bad bool"], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)

    bad_push = subprocess.run(["git", "push", str(remote), "bad"], cwd=repo, capture_output=True, text=True, check=False)
    assert bad_push.returncode != 0, bad_push.stdout + bad_push.stderr
    assert "invalid boolean value" in bad_push.stderr

    good_push = subprocess.run(["git", "push", str(remote), "main"], cwd=repo, capture_output=True, text=True, check=False)
    assert good_push.returncode == 0, good_push.stdout + good_push.stderr

    # Release workflow 1: Bump README before tagging -> pre-commit PASSES, tag + push PASSES.
    readme.write_text(clean_text.replace(f"@{live_tag}", f"@{next_tag_1}"), encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    bump_commit = subprocess.run([str(repo / ".githooks" / "pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert bump_commit.returncode == 0, bump_commit.stdout + bump_commit.stderr
    subprocess.run(["git", "commit", "-q", "-m", f"release {next_tag_1}"], cwd=repo, check=True)
    subprocess.run(["git", "tag", next_tag_1], cwd=repo, check=True)
    release_push = subprocess.run(["git", "push", str(remote), "main", next_tag_1], cwd=repo, capture_output=True, text=True, check=False)
    assert release_push.returncode == 0, release_push.stdout + release_push.stderr

    # Release workflow 2: Pushing older matching tag still PASSES.
    old_tag_push = subprocess.run(["git", "push", str(remote), live_tag], cwd=repo, capture_output=True, text=True, check=False)
    assert old_tag_push.returncode == 0, old_tag_push.stdout + old_tag_push.stderr

    # Release workflow 3: Annotated tag on commit with mismatched README MUST FAIL.
    subprocess.run(["git", "checkout", "-q", "-b", "stale_tag_branch", live_tag], cwd=repo, check=True)
    subprocess.run(["git", "tag", "-a", next_tag_bad, "-m", "mismatched tag"], cwd=repo, check=True)
    mismatch_push = subprocess.run(["git", "push", str(remote), next_tag_bad], cwd=repo, capture_output=True, text=True, check=False)
    assert mismatch_push.returncode != 0, mismatch_push.stdout + mismatch_push.stderr
    assert f"stale/mismatched action pin '@{live_tag}' (commit is tagged '@{next_tag_bad}')" in mismatch_push.stderr

    # Release workflow 4: Commit reverting README below reachable release tag MUST FAIL pre-commit.
    subprocess.run(["git", "tag", "-d", next_tag_bad], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
    readme.write_text(clean_text, encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    revert_commit = subprocess.run([str(repo / ".githooks" / "pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert revert_commit.returncode == 1, revert_commit.stdout + revert_commit.stderr
    assert f"stale action pin '@{live_tag}' (< reachable release tag '@{next_tag_1}')" in revert_commit.stderr

    # Release workflow 5: Valid annotated tag on bumped commit PASSES.
    readme.write_text(clean_text.replace(f"@{live_tag}", f"@{next_tag_2}"), encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", f"release {next_tag_2}"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "-a", next_tag_2, "-m", f"release {next_tag_2}"], cwd=repo, check=True)
    annot_push = subprocess.run(["git", "push", str(remote), "main", next_tag_2], cwd=repo, capture_output=True, text=True, check=False)
    assert annot_push.returncode == 0, annot_push.stdout + annot_push.stderr


def test_dynamic_required_inputs_removed_input_license_wip_and_pre_harness(tmp_path: Path) -> None:
    """Verify dynamic mode_required derivation, removed-input detection, license rules, WIP sibling, and pre-harness push."""
    import importlib.util
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    spec = importlib.util.spec_from_file_location("wf_action_truth_r6", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    derived = mod.derive_mode_required_inputs(REPO_ROOT / "action.yml", REPO_ROOT / "lineage.sh")
    assert ("lineage-sha256",) in derived["lineage"]
    assert ("candidate",) in derived["lineage"]
    assert ("lineage-evidence",) in derived["lineage"]
    assert ("baseline",) in derived["verify-conversion"]
    assert ("conversion-contract",) in derived["verify-conversion"]

    fake = tmp_path / "action_r6"
    (fake / ".github" / "workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github" / "workflows" / "ci-example.yml", fake / ".github" / "workflows" / "ci-example.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    # 1. Remove k-iqr from action.yml + add a new required check on WF_PROFILE in audit branch.
    yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    bad_yml = yml.replace("  k-iqr:\n    description: 'IQR outlier multiplier for curate mode.'\n    required: false\n    default: '1.5'\n", "")
    if bad_yml == yml:
        # Fallback: strip k-iqr input block via regex regardless of exact description wording.
        bad_yml = re.sub(r"  k-iqr:\n(?:    .*\n)+", "", yml)
    assert bad_yml != yml
    bad_yml = bad_yml.replace(
        '          audit)\n            if [ -z "$cand" ]; then',
        '          audit)\n            if [ -z "$WF_PROFILE" ]; then\n              echo "::error::profile required"\n              exit 2\n            fi\n            if [ -z "$cand" ]; then',
    )
    (fake / "action.yml").write_text(bad_yml, encoding="utf-8")
    # 2. Remove lineage-sha256 from Supported Modes table and inject license bypass string.
    bad_readme = (
        (REPO_ROOT / "README.md")
        .read_text(encoding="utf-8")
        .replace("`lineage-evidence`, `lineage-sha256`", "`lineage-evidence`")
        + "\nworldflux-cli is licensed under Apache-2.0 and is compatible with ROS 2.\n"
    )
    (fake / "README.md").write_text(bad_readme, encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "Optional Inputs documents removed/unknown input `k-iqr`" in proc.stderr
    assert "row `audit` missing required input `profile` from action.yml" in proc.stderr
    assert "row `lineage` missing required input `lineage-sha256` from action.yml" in proc.stderr
    assert "worldflux-cli is licensed under Apache-2.0" in proc.stderr

    # 3. Pre-push with sibling worldflux-data on committed WIP branch + pre-harness commit branch.
    parent = tmp_path / "ws_r6"
    repo = parent / "safety-gate-action"
    sib_data = parent / "worldflux-data"
    remote = tmp_path / "remote_r6.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (sib_data / "integrations/github-safety-action").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "action.yml", sib_data / "integrations/github-safety-action/action.yml")
    shutil.copyfile(REPO_ROOT / "report.py", sib_data / "integrations/github-safety-action/report.py")
    shutil.copyfile(REPO_ROOT / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh")
    _git_init(sib_data)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=sib_data, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=sib_data, check=True)
    subprocess.run(["git", "add", "."], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "clean main"], cwd=sib_data, check=True)
    subprocess.run(["git", "checkout", "-q", "-b", "wip-other"], cwd=sib_data, check=True)
    (sib_data / "integrations/github-safety-action/lineage.sh").write_text("# committed wip\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "wip"], cwd=sib_data, check=True)

    _git_init(repo)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    truth = _live_action_truth()
    subprocess.run(["git", "tag", truth["live_tag"]], cwd=repo, check=True)

    wip_push = subprocess.run(["git", "push", str(remote), "main"], cwd=repo, capture_output=True, text=True, check=False)
    assert wip_push.returncode == 0, wip_push.stdout + wip_push.stderr

    subprocess.run(["git", "checkout", "-q", "--orphan", "pre-harness"], cwd=repo, check=True)
    subprocess.run(["git", "rm", "-rf", "-q", "."], cwd=repo, check=True)
    (repo / "README.md").write_text("# legacy\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "pre harness"], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
    pre_push = subprocess.run(["git", "push", str(remote), "pre-harness"], cwd=repo, capture_output=True, text=True, check=False)
    assert pre_push.returncode == 0, pre_push.stdout + pre_push.stderr
    assert "predates documentation-truth harness" in pre_push.stderr
    assert "FileNotFoundError" not in pre_push.stderr

    # 4. Round 7: Action hz default mismatch, min CLI version mismatch, wrapper license contradiction, and pure harness deletion.
    bad_meta_readme = (
        (REPO_ROOT / "README.md")
        .read_text(encoding="utf-8")
        .replace("(default `30`)", "(default `99`)")
        .replace("3.9.0", "3.1.0")
        .replace(
            "This GitHub Action wrapper is licensed under the [MIT License](LICENSE).",
            "This GitHub Action wrapper is licensed under BUSL-1.1.",
        )
    )
    (fake / "README.md").write_text(bad_meta_readme, encoding="utf-8")
    meta_proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert meta_proc.returncode == 1
    assert "row `chunk-audit` missing hz default `30`" in meta_proc.stderr
    assert "row `accept` missing minimum CLI version '3.9.0'" in meta_proc.stderr
    assert "action wrapper license contradicts MIT LICENSE" in meta_proc.stderr

    subprocess.run(["git", "checkout", "-q", "-b", "delete-harness", "main"], cwd=repo, check=True)
    subprocess.run(["git", "rm", "-q", "scripts/verify_doc_truth.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "drop harness only"], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
    del_push = subprocess.run(["git", "push", str(remote), "delete-harness"], cwd=repo, capture_output=True, text=True, check=False)
    assert del_push.returncode != 0, del_push.stdout + del_push.stderr
    assert "was deleted in commit" in del_push.stderr


def test_coordinated_branch_linked_worktree_and_hw_fail_on_checks(tmp_path: Path) -> None:
    """Verify coordinated feat/sync push, linked worktree sibling discovery, and P3 Action checks."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r8"
    (fake / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    shutil.copyfile(REPO_ROOT / "action.yml", fake / "action.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    truth = _live_action_truth()
    cur_maj = int(truth["live_tag"][1:].split(".", 1)[0])
    cur_mpin = f"v{cur_maj}"
    bad_mpin = f"v{cur_maj + 1}"
    bad_rm = (
        (REPO_ROOT / "README.md")
        .read_text(encoding="utf-8")
        .replace("(`worldflux-cli >= 3.9.0`)", "(`worldflux-cli >= 3.0.0`)")
        .replace("default `./rollouts`", "default `./other`")
        .replace(f"uses: worldflux/safety-gate-action@{cur_mpin}  #", f"uses: worldflux/safety-gate-action@{bad_mpin}  #")
        + f"\n```yaml\n- uses: worldflux/safety-gate-action@{bad_mpin}\n  with:\n    mode: onnx-budget\n    candidate: ./m.onnx\n    hardware: fake-gpu\n    fail-on: bogus-fail\n```\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    p = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(REPO_ROOT.parent), "--require-cli"],
        capture_output=True, text=True, check=False,
    )
    assert p.returncode == 1
    assert "row `accept` missing minimum CLI version '3.9.0'" in p.stderr
    assert "row `batch` missing inputs-path default `./rollouts`" in p.stderr
    assert f"inconsistent major action pin '@{bad_mpin}'" in p.stderr
    assert "invalid hardware 'fake-gpu'" in p.stderr
    assert "invalid fail-on 'bogus-fail'" in p.stderr

    # Coordinated feat/sync push & linked worktree sibling discovery.
    parent = tmp_path / "ws_r8"
    repo = parent / "safety-gate-action"
    sib_data = parent / "worldflux-data"
    remote = tmp_path / "remote_r8.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (sib_data / "integrations/github-safety-action").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "action.yml", sib_data / "integrations/github-safety-action/action.yml")
    shutil.copyfile(REPO_ROOT / "report.py", sib_data / "integrations/github-safety-action/report.py")
    shutil.copyfile(REPO_ROOT / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh")
    for d in (repo, sib_data):
        _git_init(d)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=d, check=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=d, check=True)
        subprocess.run(["git", "add", "."], cwd=d, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "main"], cwd=d, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "tag", _live_action_truth()["live_tag"]], cwd=repo, check=True)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)

    for d in (repo, sib_data):
        subprocess.run(["git", "checkout", "-q", "-b", "feat/sync"], cwd=d, check=True)
    for lin in (repo / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh"):
        lin.write_text(lin.read_text(encoding="utf-8") + "\n# coordinated sync\n", encoding="utf-8")
    subprocess.run(["git", "add", "lineage.sh"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "sync action"], cwd=repo, check=True)
    subprocess.run(["git", "add", "integrations/github-safety-action/lineage.sh"], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "sync data"], cwd=sib_data, check=True)
    sync_push = subprocess.run(["git", "push", str(remote), "feat/sync"], cwd=repo, capture_output=True, text=True, check=False)
    assert sync_push.returncode == 0, sync_push.stdout + sync_push.stderr

    wt_dir = tmp_path / "isolated" / "wt"
    wt_dir.parent.mkdir(parents=True)
    subprocess.run(["git", "worktree", "add", "-q", "-b", "wt-bad", str(wt_dir), "main"], cwd=repo, check=True)
    (wt_dir / "lineage.sh").write_text((wt_dir / "lineage.sh").read_text(encoding="utf-8") + "\n# wt mismatch\n", encoding="utf-8")
    subprocess.run(["git", "add", "lineage.sh"], cwd=wt_dir, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "wt bad"], cwd=wt_dir, check=True)
    wt_push = subprocess.run(["git", "push", str(remote), "wt-bad"], cwd=wt_dir, capture_output=True, text=True, check=False)
    assert wt_push.returncode != 0, wt_push.stdout + wt_push.stderr
    assert "lineage.sh mismatch with worldflux-data" in wt_push.stderr
    subprocess.run(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo, check=True)

    # Empty-stdin pre-push exits 0 even when HEAD is broken.
    subprocess.run(["git", "checkout", "-q", "-b", "broken-head", "main"], cwd=repo, check=True)
    (repo / "lineage.sh").write_text((repo / "lineage.sh").read_text(encoding="utf-8") + "\n# broken\n", encoding="utf-8")
    subprocess.run(["git", "add", "lineage.sh"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "broken head"], cwd=repo, check=True)
    empty_hook = subprocess.run([str(repo / ".githooks/pre-push")], cwd=repo, input="", capture_output=True, text=True, check=False)
    assert empty_hook.returncode == 0, empty_hook.stdout + empty_hook.stderr

    # Coordinated tag push on feat/sync passes sibling parity.
    subprocess.run(["git", "checkout", "-q", "feat/sync"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v-sync-test"], cwd=repo, check=True)
    tag_push = subprocess.run(["git", "push", str(remote), "v-sync-test"], cwd=repo, capture_output=True, text=True, check=False)
    assert tag_push.returncode == 0, tag_push.stdout + tag_push.stderr


def _make_fake_sibling_cli_ci(parent_dir: Path) -> Path:
    """Create a minimal sibling worldflux-cli CI matrix for CI-isolated wheel-target checks."""
    ci_path = parent_dir / "worldflux-cli/.github/workflows/ci.yml"
    ci_path.parent.mkdir(parents=True, exist_ok=True)
    ci_path.write_text(
        "jobs:\n  wheels:\n    matrix:\n      include:\n"
        "        - arch: x86_64\n        - arch: aarch64\n"
        "        - platform_tag: macosx_11_0_arm64\n        - platform_tag: win_amd64\n",
        encoding="utf-8",
    )
    return parent_dir


def test_stale_cli_install_section_and_dirty_sibling_cli(tmp_path: Path) -> None:
    """Verify Action detects stale uvx/prose CLI pins, missing install-* in Optional Inputs, and isolates dirty sibling CLI."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    maj, min_, _ = (int(x) for x in pin_m.group(1).split("."))
    stale_same = f"{maj}.{max(0, min_ - 4)}.0" if min_ >= 4 else f"{maj}.99.0"

    fake = tmp_path / "action_r9"
    (fake / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    shutil.copyfile(REPO_ROOT / "action.yml", fake / "action.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    bad_rm = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    bad_rm = re.sub(r"^- `install-video:.*\n", "", bad_rm, flags=re.MULTILINE)
    bad_rm += f"\nRun `uvx --from worldflux-cli==2.5.0 wflux --help` or `worldflux-cli v{stale_same}`.\n"
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty_parent"), "--require-cli"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1
    assert "Optional Inputs section missing install input `install-video`" in proc.stderr
    assert "worldflux-cli==2.5.0" in proc.stderr
    assert f"worldflux-cli v{stale_same}" in proc.stderr

    # Dirty sibling worldflux-cli working tree with syntax error must NOT break pre-commit or pre-push.
    sib_cli_src = REPO_ROOT.parent / "worldflux-cli"
    if not (sib_cli_src / "src/worldflux_cli/cli.py").is_file():
        return
    parent = tmp_path / "ws_r9"
    repo = parent / "safety-gate-action"
    sib_cli = parent / "worldflux-cli"
    remote = tmp_path / "remote_r9.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    shutil.copytree(sib_cli_src, sib_cli, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "target"))
    for d in (repo, sib_cli):
        _git_init(d)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=d, check=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=d, check=True)
        subprocess.run(["git", "add", "."], cwd=d, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "main"], cwd=d, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "tag", _live_action_truth()["live_tag"]], cwd=repo, check=True)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    (sib_cli / "src/worldflux_cli/cli.py").write_text("def broken(:\n", encoding="utf-8")

    # Run with clean site-packages (-E -s -B) via pre-commit and pre-push.
    pc = subprocess.run([str(repo / ".githooks/pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert pc.returncode == 0, pc.stdout + pc.stderr
    pp = subprocess.run(["git", "push", str(remote), "main"], cwd=repo, capture_output=True, text=True, check=False)
    assert pp.returncode == 0, pp.stdout + pp.stderr


def test_strict_versions_moving_tag_range_wheels_worktree_precommit_and_nonhead_tag(tmp_path: Path) -> None:
    """Verify strict Action version detection (shared + standalone), moving tag check, default range, wheels, worktree pre-commit, and non-HEAD tag sync."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    truth = _live_action_truth()
    live_tag = truth["live_tag"]
    maj_tag = f"v{live_tag[1:].split('.', 1)[0]}"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    cli_ver = pin_m.group(1)
    cmaj, cmin, _ = (int(x) for x in cli_ver.split("."))
    stale_same = f"{cmaj}.{max(0, cmin - 4)}.0" if cmin >= 4 else f"{cmaj}.99.0"

    fake = tmp_path / "action_r10"
    (fake / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    shutil.copyfile(REPO_ROOT / "action.yml", fake / "action.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        .replace(f"(`wflux` `v{cli_ver}`)", f"(`wflux` `v{stale_same}`)", 1)
        .replace(f"`worldflux-cli` `v{cli_ver}`", f"`worldflux-cli` `v{stale_same}`", 1)
        .replace(">=3.0.0,<4.0.0", ">=3.1.0,<4.0.0", 1)
        .replace("`4` native wheel targets across `3` OSes", "`9` native wheel targets across `2` OSes", 1)
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    fake_sibs = _make_fake_sibling_cli_ci(tmp_path / "fake_sibs_r10")
    # Both shared-core (simulated via sibling ci.yml) AND standalone fallback must catch non-adjacent backticked stale versions!
    for sib_parent in (fake_sibs, tmp_path / "empty_parent"):
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent)],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, f"missed for {sib_parent}"
        assert stale_same in proc.stderr, proc.stderr
        assert "missing default CLI version range '>=3.0.0,<4.0.0'" in proc.stderr, proc.stderr
        if sib_parent == fake_sibs:
            assert "claims 9 native wheel targets across 2 OSes" in proc.stderr, proc.stderr

    # Stale moving @vN tag pointing to older commit must fail.
    parent = tmp_path / "ws_r10"
    repo = parent / "safety-gate-action"
    sib_data = parent / "worldflux-data"
    sib_cli = parent / "worldflux-cli"
    remote = tmp_path / "remote_r10.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (sib_data / "integrations/github-safety-action").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "action.yml", sib_data / "integrations/github-safety-action/action.yml")
    shutil.copyfile(REPO_ROOT / "report.py", sib_data / "integrations/github-safety-action/report.py")
    shutil.copyfile(REPO_ROOT / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh")
    sib_cli_src = REPO_ROOT.parent / "worldflux-cli"
    has_cli = (sib_cli_src / "src/worldflux_cli/cli.py").is_file()
    if has_cli:
        shutil.copytree(sib_cli_src, sib_cli, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "target"))
    for d in (repo, sib_data, *((sib_cli,) if has_cli else ())):
        _git_init(d)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=d, check=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=d, check=True)
        subprocess.run(["git", "add", "."], cwd=d, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=d, check=True)
    subprocess.run(["git", "tag", maj_tag], cwd=repo, check=True)
    rm = repo / "README.md"
    rm_orig = rm.read_text(encoding="utf-8")
    rm.write_text(rm_orig + "\n<!-- release bump -->\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "latest"], cwd=repo, check=True)
    subprocess.run(["git", "tag", live_tag], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)

    mv_rm = rm_orig.replace(f"uses: worldflux/safety-gate-action@{live_tag}", f"uses: worldflux/safety-gate-action@{maj_tag}", 1)
    rm.write_text(mv_rm, encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    mv_pc = subprocess.run([str(repo / ".githooks/pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert mv_pc.returncode == 1, mv_pc.stdout + mv_pc.stderr
    assert f"stale moving major tag '@{maj_tag}' points to" in mv_pc.stderr
    subprocess.run(["git", "reset", "-q", "HEAD", "README.md"], cwd=repo, check=True)
    rm.write_text(rm_orig + "\n<!-- release bump -->\n", encoding="utf-8")

    # Linked worktree pre-commit MUST resolve sibling CLI and reject bad wflux flag (not skip!).
    if has_cli:
        wt_dir = tmp_path / "isolated" / "wt"
        wt_dir.parent.mkdir(parents=True)
        subprocess.run(["git", "worktree", "add", "-q", "-b", "wt-cli", str(wt_dir), "main"], cwd=repo, check=True)
        wt_rm = wt_dir / "README.md"
        wt_rm.write_text(wt_rm.read_text(encoding="utf-8") + "\n```bash\nwflux diff a b --bad-wt-flag\n```\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=wt_dir, check=True)
        wt_pc = subprocess.run([str(wt_dir / ".githooks/pre-commit")], cwd=wt_dir, capture_output=True, text=True, check=False)
        assert wt_pc.returncode == 1, wt_pc.stdout + wt_pc.stderr
        assert "unknown flag '--bad-wt-flag'" in wt_pc.stderr
        subprocess.run(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo, check=True)

    # Non-checked-out coordinated feat/sync tag push must succeed while sitting on main.
    for d in (repo, sib_data):
        subprocess.run(["git", "checkout", "-q", "-b", "feat/sync"], cwd=d, check=True)
    for lin in (repo / "lineage.sh", sib_data / "integrations/github-safety-action/lineage.sh"):
        lin.write_text(lin.read_text(encoding="utf-8") + "\n# nonhead sync\n", encoding="utf-8")
    subprocess.run(["git", "add", "lineage.sh"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "sync action"], cwd=repo, check=True)
    subprocess.run(["git", "tag", "v-nonhead-sync"], cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
    subprocess.run(["git", "add", "integrations/github-safety-action/lineage.sh"], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "sync data"], cwd=sib_data, check=True)
    tp = subprocess.run(["git", "push", str(remote), "v-nonhead-sync"], cwd=repo, capture_output=True, text=True, check=False)
    assert tp.returncode == 0, tp.stdout + tp.stderr


def test_standalone_unicode_multi_wheel_license_stub_and_staged_delete(tmp_path: Path) -> None:
    """Verify standalone Unicode anchors, 2nd wheel count, broadened license checks, broken python3 stub skip, and staged harness deletion."""
    import os
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r11"
    (fake / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    shutil.copyfile(REPO_ROOT / "action.yml", fake / "action.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        + "\n## 日本語見出し\nSee [ok](#日本語見出し) and [bad](#存在しない).\n"
        + "Second line: `9` native wheel targets across `2` OSes.\n"
        + "worldflux-cli is MIT licensed.\nThe CLI is Apache-2.0 licensed.\nwflux ships under the Apache License 2.0.\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    fake_sibs = _make_fake_sibling_cli_ci(tmp_path / "fake_sibs_r11")
    for sib_parent in (fake_sibs, tmp_path / "empty_parent"):
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent)],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1
        assert "#日本語見出し" not in proc.stderr, proc.stderr
        assert "broken internal anchor link -> #存在しない" in proc.stderr, proc.stderr
        assert "worldflux-cli is MIT licensed" in proc.stderr, proc.stderr
        assert "The CLI is Apache-2.0 licensed" in proc.stderr, proc.stderr
        assert "wflux ships under the Apache License 2.0" in proc.stderr, proc.stderr
        if sib_parent == fake_sibs:
            assert "claims 9 native wheel targets across 2 OSes" in proc.stderr, proc.stderr

    repo = tmp_path / "act_git_r11"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    _git_init(repo)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", _live_action_truth()["live_tag"]], cwd=repo, check=True)

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    bad_py = stub_bin / "python3"
    bad_py.write_text("#!/bin/sh\nexit 49\n", encoding="utf-8")
    bad_py.chmod(0o755)
    (stub_bin / "python").symlink_to(shutil.which("python3") or sys.executable)
    for tool in ("git", "bash", "mktemp", "rm", "dirname", "mkdir", "tar", "env"):
        found = shutil.which(tool)
        if found:
            (stub_bin / tool).symlink_to(found)
    env = {**os.environ, "PATH": str(stub_bin)}
    stub_pc = subprocess.run([str(repo / ".githooks/pre-commit")], cwd=repo, capture_output=True, text=True, env=env, check=False)
    assert stub_pc.returncode == 0, stub_pc.stdout + stub_pc.stderr

    subprocess.run(["git", "rm", "--cached", "-q", "scripts/verify_doc_truth.py"], cwd=repo, check=True)
    del_pc = subprocess.run([str(repo / ".githooks/pre-commit")], cwd=repo, capture_output=True, text=True, env=env, check=False)
    assert del_pc.returncode == 1, del_pc.stdout + del_pc.stderr
    assert "missing or staged for deletion" in del_pc.stderr


def test_sentence_end_and_legitimate_prose_both_modes(tmp_path: Path) -> None:
    """Verify sentence-ending stale versions, prose exemptions, and python -m worldflux_cli rejection in standalone and sibling modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    cli_ver = pin_m.group(1)
    cmaj, cmin, _ = (int(x) for x in cli_ver.split("."))
    stale_same = f"{cmaj}.{max(0, cmin - 1)}.0" if cmin >= 1 else f"{cmaj}.99.0"

    fake = tmp_path / "action_r12"
    (fake / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    shutil.copyfile(REPO_ROOT / "action.yml", fake / "action.yml")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        + f"\nThe current worldflux-cli is v{stale_same}.\n"
        + "Requires cryptography 43.0.1 for Ed25519.\n"
        + f"Fixed in v{stale_same}: crash on empty input.\n"
        + "Compare with MCAP CLI v1.4.2 output.\n"
        + "```bash\npython -m worldflux_cli diff a b\n```\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1
        assert stale_same in proc.stderr, proc.stderr
        assert "is not runnable (worldflux_cli has no __main__.py)" in proc.stderr, proc.stderr
        for legit in ("cryptography", "MCAP CLI", "Fixed in"):
            assert legit not in proc.stderr, f"false positive {legit!r} in:\n{proc.stderr}"


def test_range_satisfiability_pin_in_range_lineage_exits_and_license_verbs(tmp_path: Path) -> None:
    """Verify unsatisfiable ranges, out-of-range pins, lineage exit drift, license verbs, and prose controls in both modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    cli_ver = pin_m.group(1)
    cmaj, cmin, _ = (int(x) for x in cli_ver.split("."))
    next_maj = f"{cmaj + 1}.0.0"
    stale_same = f"{cmaj}.{max(0, cmin - 1)}.0" if cmin >= 1 else f"{cmaj}.99.0"

    fake = tmp_path / "action_r13"
    (fake / ".github/workflows").mkdir(parents=True)
    orig_yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    bad_yml = re.sub(
        r"worldflux-cli>=\d+\.\d+\.\d+,<\d+\.\d+\.\d+",
        f"worldflux-cli>={next_maj},<{next_maj}",
        orig_yml,
        count=1,
    )
    assert bad_yml != orig_yml
    (fake / "action.yml").write_text(bad_yml, encoding="utf-8")
    shutil.copyfile(REPO_ROOT / "lineage.sh", fake / "lineage.sh")
    shutil.copyfile(REPO_ROOT / "LICENSE", fake / "LICENSE")
    (fake / ".github/workflows/ci-example.yml").write_text(
        ci_txt.replace(f"worldflux-cli=={cli_ver}", f"worldflux-cli=={next_maj}"),
        encoding="utf-8",
    )
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        .replace(f"`worldflux-cli=={cli_ver}`", f"`worldflux-cli=={next_maj}`", 1)
        .replace("BROKEN (1)", "BROKEN (4)")
        + "\nreleased under the MIT License.\n"
        + f"Compared with worldflux-cli {stale_same}, output is unchanged.\n"
        + f"worldflux-cli {stale_same} and earlier do not support lineage.\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1
        assert f"unsatisfiable CLI range '>={next_maj},<{next_maj}'" in proc.stderr, proc.stderr
        assert "contradicts range" in proc.stderr, proc.stderr
        assert "lineage BROKEN exit claims 4, lineage.py returns 1" in proc.stderr, proc.stderr
        assert "released under the MIT License" in proc.stderr, proc.stderr
        assert stale_same not in proc.stderr, proc.stderr


def test_report_py_parity_and_license_controls(tmp_path: Path) -> None:
    """Verify report.py sibling parity and Round 14 Action license/history controls in both modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    cli_ver = pin_m.group(1)
    cmaj, cmin, _ = (int(x) for x in cli_ver.split("."))
    stale_same = f"{cmaj}.{max(0, cmin - 1)}.0" if cmin >= 1 else f"{cmaj}.99.0"

    fake = tmp_path / "action_r14"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        + "\n\nThis Action wrapper is released under the MIT License.\n\n"
        + f"worldflux-cli {stale_same} added conversion checks.\n\n"
        + "Apache-2.0 `wflux`\n\n"
        + "worldflux-cli license: Apache-2.0\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "Apache-2.0 wflux" in proc.stderr, proc.stderr
        assert "worldflux-cli license: Apache-2.0" in proc.stderr, proc.stderr
        assert "This Action wrapper" not in proc.stderr, proc.stderr
        assert f"worldflux-cli {stale_same} added" not in proc.stderr, proc.stderr

    # report.py sibling mismatch must fail --check-siblings --require-siblings.
    sib_ws = tmp_path / "ws_r14"
    sib_mono = sib_ws / "worldflux-data" / "integrations" / "github-safety-action"
    sib_mono.mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh"):
        shutil.copyfile(REPO_ROOT / fname, sib_mono / fname)
    (sib_mono / "report.py").write_text((sib_mono / "report.py").read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
    clean_act = tmp_path / "clean_act_r14"
    shutil.copytree(REPO_ROOT, clean_act, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    par_proc = subprocess.run(
        [
            sys.executable, "-E", "-s", "-B", str(script),
            "--root", str(clean_act),
            "--check-siblings", "--require-siblings",
            "--siblings-parent", str(sib_ws),
        ],
        capture_output=True, text=True, check=False,
    )
    assert par_proc.returncode == 1, par_proc.stdout + par_proc.stderr
    assert "sibling parity: report.py mismatch with worldflux-data" in par_proc.stderr, par_proc.stderr


def test_license_inversion_both_modes(tmp_path: Path) -> None:
    """Verify formatted/semicolon license inversions and Licensing table inversion fail in both modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    pin_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_txt)
    assert pin_m is not None
    cli_ver = pin_m.group(1)

    fake = tmp_path / "action_r15"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        (REPO_ROOT / "README.md")
        .read_text(encoding="utf-8")
        .replace(
            f"Business Source License 1.1 (`BUSL-1.1`, `worldflux-cli=={cli_ver}`)",
            f"Apache-2.0 (`Apache-2.0`, `worldflux-cli=={cli_ver}`)",
            1,
        )
        + "\n\nIt is licensed under `Apache-2.0` (free for non-production; legacy `v2.6.3` remains `Apache-2.0`).\n\n"
        + f"`v{cli_ver}` is **Apache-2.0**\n\n"
        + "This Action wrapper is released under the MIT License.\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "It is licensed under Apache-2.0" in proc.stderr, proc.stderr
        assert f"v{cli_ver} is Apache-2.0" in proc.stderr, proc.stderr
        assert f"Licensing section must pair 'BUSL-1.1' with current 'worldflux-cli=={cli_ver}'" in proc.stderr, proc.stderr
        assert "This Action wrapper" not in proc.stderr, proc.stderr


def test_action_wrapper_link_license_flip(tmp_path: Path) -> None:
    """Verify flipping the Markdown-linked Action wrapper license from MIT to Apache fails in both modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r16"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    orig_rm = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    bad_rm = orig_rm.replace(
        "This GitHub Action wrapper is licensed under the [MIT License](LICENSE).",
        "This GitHub Action wrapper is licensed under the [Apache License 2.0](LICENSE).",
        1,
    )
    assert bad_rm != orig_rm
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "action wrapper license disclosure missing 'MIT License'" in proc.stderr, proc.stderr
        assert "action wrapper license contradicts MIT LICENSE" in proc.stderr, proc.stderr


def test_overbroad_free_local_shorthand(tmp_path: Path) -> None:
    """Verify overbroad 'FREE LOCAL/OSS CI' shorthand fails in both standalone and sibling modes."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r17"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        + "\n\nBUSL-1.1 · FREE LOCAL/OSS CI · v2.6.3 Apache-2.0\n\n"
        + "`worldflux-cli` Apache-2.0 wedge\n\n"
        + "Open-Core CLI (Apache-2.0)\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "overly broad BUSL-1.1 free-use shorthand" in proc.stderr, proc.stderr
        assert "worldflux-cli Apache-2.0" in proc.stderr, proc.stderr
        assert "Open-Core CLI (Apache-2.0)" in proc.stderr, proc.stderr


def test_vendored_shared_core_parity() -> None:
    """Verify vendored _verify_doc_truth_shared.py enforces license/version rules with zero _local duplicates."""
    import importlib.util
    import re
    import sys

    action_script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    a_spec = importlib.util.spec_from_file_location("action_verify_doc_truth_r19", action_script)
    assert a_spec is not None and a_spec.loader is not None
    action_mod = importlib.util.module_from_spec(a_spec)
    sys.modules[a_spec.name] = action_mod
    a_spec.loader.exec_module(action_mod)

    for removed_fn in (
        "_check_license_local",
        "_is_exempt_license_local",
        "_check_stale_cli_local",
        "_is_exempt_stale_cli_local",
        "_check_action_ranges_local",
        "_resolve_incomplete_domain_local",
        "_check_cli_exits_local",
        "_argparse_validate_markdown",
    ):
        assert not hasattr(action_mod, removed_fn), f"duplicated helper must be deleted: {removed_fn}"
    vendored_mod = action_mod._load_vendored_shared_core(REPO_ROOT)

    ci_text = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    ver_m = re.search(r"worldflux-cli==(\d+\.\d+\.\d+)", ci_text)
    assert ver_m is not None
    cli_ver = ver_m.group(1)
    maj, min_, _ = (int(p) for p in cli_ver.split("."))
    prev = f"{maj}.{max(0, min_ - 1)}.0" if min_ >= 1 else f"{max(1, maj - 1)}.9.0"
    next_maj = maj + 1

    license_cases = (
        ("The current CLI ships under Apache-2.0.", True),
        ("worldflux-cli は Apache-2.0 ライセンスです", True),
        ("worldflux-cli is licensed under Apache-2.0.", True),
        ("Open-Core CLI (Apache-2.0)", True),
        ("`worldflux-cli` Apache-2.0 wedge", True),
        ("FREE LOCAL/OSS CI", True),
        (f"v{cli_ver} is MIT", True),
        ("This Action wrapper is licensed under the MIT License.", False),
        ("Legacy v2.6.3 is permanently under Apache-2.0.", False),
        (f"worldflux-cli v{cli_ver} is BUSL-1.1.", False),
        ("`worldflux-cli` は Apache-2.0 保守モードへ移行", False),
        ("BUSL-1.1 · FREE NON-PROD / ADVISORY / PUBLIC OSS CI · v2.6.3 Apache-2.0", False),
    )
    version_cases = (
        (f"uvx --from worldflux-cli=={prev} wflux --help", True),
        (f"pip install worldflux-cli=={prev}", True),
        (f"The current worldflux-cli is v{prev}.", True),
        (f"worldflux_cli-{prev}-py3-none-any.whl", True),
        (f"`worldflux-cli` `v{prev}` is source-available.", True),
        (f"pip install worldflux-cli=={cli_ver}", False),
        (f"worldflux-cli>={prev},<{next_maj}.0.0", False),
        (f"worldflux-cli {prev} fixes a crash.", False),
        ("Legacy Apache-2.0 (worldflux-cli==2.6.3)", False),
        ("SARIF 2.1.0 report", False),
    )

    for text, expect_fail in license_cases:
        errs = vendored_mod.check_license_accuracy("t.md", text)
        assert bool(errs) == expect_fail, f"vendored license mismatch for {text!r}: {errs}"
    for text, expect_fail in version_cases:
        errs = vendored_mod.check_stale_cli_versions("t.md", text, cli_ver, strict_all_versions=True)
        assert bool(errs) == expect_fail, f"vendored version mismatch for {text!r}: {errs}"

    shared_script = REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py"
    vendored_script = REPO_ROOT / "scripts/_verify_doc_truth_shared.py"
    if shared_script.is_file():
        assert vendored_script.read_bytes() == shared_script.read_bytes(), (
            "scripts/_verify_doc_truth_shared.py must be byte-identical to worldflux-cli/scripts/verify_doc_truth.py"
        )


def test_accept_conversion_exits_release_doc_and_parity(tmp_path: Path) -> None:
    """Verify accept/conversion exit code checks, release-doc separation, and local/shared exit parity."""
    import importlib.util
    import shutil
    import subprocess
    import sys

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "--action-tag" in readme_text and "do **not** pass `--to`" in readme_text

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r20"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = readme_text.replace("REJECT (1)", "REJECT (2)", 1).replace("MISMATCH exits 1", "MISMATCH exits 4", 1)
    assert bad_rm != readme_text
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    sib_cli = REPO_ROOT.parent / "worldflux-cli"
    if (sib_cli / "scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "accept REJECT exit claims 2" in proc.stderr, proc.stderr
        assert "conversion MISMATCH exit claims 4" in proc.stderr, proc.stderr

    # Mutating delivery.py REJECT code in a copied CLI src must be caught via cli_src_override even without siblings.
    a_spec = importlib.util.spec_from_file_location("action_verify_doc_truth_r20", script)
    assert a_spec is not None and a_spec.loader is not None
    action_mod = importlib.util.module_from_spec(a_spec)
    sys.modules[a_spec.name] = action_mod
    a_spec.loader.exec_module(action_mod)
    if (sib_cli / "src/worldflux_cli/delivery.py").is_file():
        fake_src = tmp_path / "cli_src_r20"
        shutil.copytree(sib_cli / "src", fake_src, ignore=shutil.ignore_patterns("__pycache__"))
        del_py = fake_src / "worldflux_cli/delivery.py"
        del_txt = del_py.read_text(encoding="utf-8")
        assert '"REJECT": 1' in del_txt
        del_py.write_text(del_txt.replace('"REJECT": 1', '"REJECT": 5', 1), encoding="utf-8")
        vendored_mod = action_mod._load_vendored_shared_core(REPO_ROOT)
        loaded_exits = action_mod._load_cli_exits_for_action(fake, tmp_path / "empty_parent", fake_src, vendored_mod)
        assert loaded_exits.get("accept_REJECT") == 5, loaded_exits
        mut_errs = vendored_mod.check_exit_code_claims("README.md", readme_text, loaded_exits)
        assert any("delivery.py returns 5" in e for e in mut_errs), mut_errs

    vendored_mod = action_mod._load_vendored_shared_core(REPO_ROOT)
    # Vendored exit-code checker cases.
    sample_exits = {
        "lineage_VERIFIED": 0, "lineage_RECORDED": 0, "lineage_BROKEN": 1, "lineage_INCOMPLETE": 3,
        "accept_ACCEPT": 0, "accept_REJECT": 1, "accept_INCOMPLETE": 3, "accept_REVIEW": 4,
        "conversion_MATCH": 0, "conversion_MISMATCH": 1, "conversion_INCOMPLETE": 3,
    }
    cases = (
        ("REJECT (2), INCOMPLETE (7) and REVIEW (4)", True),
        ("MATCH exits 0, MISMATCH exits 4, INCOMPLETE exits 3", True),
        ("| VERIFIED | 0 |\n| BROKEN | 5 |\n| INCOMPLETE | 3 |", True),
        ("REJECT (1), INCOMPLETE (3) and REVIEW (4)", False),
        ("MATCH exits 0, MISMATCH exits 1, INCOMPLETE exits 3", False),
        ("code review (2) and match (1)", False),
    )
    for text, expect_fail in cases:
        errs = vendored_mod.check_exit_code_claims("README.md", text, sample_exits)
        assert bool(errs) == expect_fail, f"vendored exit mismatch for {text!r}: {errs}"


def test_argparse_missing_value_and_bad_type(tmp_path: Path) -> None:
    """Verify README command blocks fail real argparse on missing option value and invalid int type."""
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    fake = tmp_path / "action_r21"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        + "\n```bash\n"
        + "wflux diff a.mcap b.mcap --sarif\n"
        + "wflux chunk-audit a.jsonl --chunk-size many\n"
        + "```\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")

    sib_parents = [tmp_path / "empty_parent"]
    if (REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py").is_file():
        sib_parents.append(REPO_ROOT.parent)
    for sib_parent in sib_parents:
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(sib_parent), "--require-cli"],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "expected one argument" in proc.stderr, proc.stderr
        assert "invalid int value" in proc.stderr, proc.stderr


def test_action_release_doc_and_third_party_prose_controls() -> None:
    """Verify Action tag release instructions cover CLI badges and standalone/shared prose parity."""
    import importlib.util
    import sys

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    rel_idx = readme.find("When releasing a new `safety-gate-action` tag")
    assert rel_idx >= 0, "README.md missing Action tag release instructions"
    rel_sent = readme[rel_idx : readme.find("\n", rel_idx)]
    for target in (
        "README.md",
        "worldflux-data/README.md",
        "worldflux-cli/README.md",
        "worldflux-data/packages/worldflux-cli/README.md",
    ):
        assert target in rel_sent, f"Action tag release instructions missing {target!r}: {rel_sent}"

    ver = worldflux_cli.__version__
    maj, min_, pat = (int(p) for p in ver.split("."))
    prev = f"{maj}.{min_ - 1}.0" if min_ >= 1 else (f"{maj}.0.{pat - 1}" if pat >= 1 else f"{maj}.0.99")

    a_spec = importlib.util.spec_from_file_location("action_verify_doc_truth_r23", REPO_ROOT / "scripts/verify_doc_truth.py")
    assert a_spec is not None and a_spec.loader is not None
    action_mod = importlib.util.module_from_spec(a_spec)
    sys.modules[a_spec.name] = action_mod
    a_spec.loader.exec_module(action_mod)

    lic_cases = (
        ("MCAP is released under the Apache-2.0 license by Foxglove.", False),
        ("The Rerun SDK is available under the MIT License.", False),
        ("worldflux-cli is released under the Apache-2.0 license.", True),
        ("WorldFlux CLI is available under the MIT License.", True),
        ("released under the MIT License.", True),
    )
    ver_cases = (
        (f"Lineage reports changed in v{ver}; v{prev} receipts still verify.", False),
        (f"worldflux-cli=={prev}", True),
        (f"Current release: v{prev}", True),
    )
    vendored_mod = action_mod._load_vendored_shared_core(REPO_ROOT)
    for text, expect_fail in lic_cases:
        l_errs = vendored_mod.check_license_accuracy("README.md", text)
        assert bool(l_errs) == expect_fail, f"vendored license mismatch for {text!r}: {l_errs}"
    for text, expect_fail in ver_cases:
        v_errs = vendored_mod.check_stale_cli_versions("README.md", text, ver)
        assert bool(v_errs) == expect_fail, f"vendored version mismatch for {text!r}: {v_errs}"


def test_action_hardware_fail_on_prose_controls_and_shared_parity(tmp_path: Path) -> None:
    """Verify P2-4 Action README checks, Round 24 prose controls, and exact regex-table parity vs shared core."""
    import importlib.util
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    a_spec = importlib.util.spec_from_file_location("action_verify_doc_truth_r24", script)
    assert a_spec is not None and a_spec.loader is not None
    action_mod = importlib.util.module_from_spec(a_spec)
    sys.modules[a_spec.name] = action_mod
    a_spec.loader.exec_module(action_mod)

    ver = worldflux_cli.__version__
    maj, min_, pat = (int(p) for p in ver.split("."))
    prev = f"{maj}.{min_ - 1}.0" if min_ >= 1 else (f"{maj}.0.{pat - 1}" if pat >= 1 else f"{maj}.0.99")
    older = f"{maj}.{max(0, min_ - 2)}.0" if min_ >= 2 else prev

    # P2-4 & terse license mutations fail in standalone mode (no siblings).
    fake = tmp_path / "action_r24"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    orig_rm = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    bad_rm = (
        orig_rm.replace("`orin-nano`", "`orin-fake`", 1)
        .replace("The default is `not-matched`.", "The default is `always-fail`.", 1)
        + "\n\n`worldflux-cli` is Apache-2.0.\n"
        + "Use `mode: ghost-mode` and inspect `steps.x.outputs.ghost_out`.\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    for needle in (
        "missing hardware choice `orin-nano`",
        "lists unknown hardware choice `orin-fake`",
        "default fail-on claims `always-fail`, action.yml expects `not-matched`",
        "unqualified Apache-2.0 claim",
        "unknown action mode `ghost-mode`",
        "unknown action output `ghost_out`",
    ):
        assert needle in proc.stderr, f"missing {needle!r} in:\n{proc.stderr}"

    vendored_mod = action_mod._load_vendored_shared_core(REPO_ROOT)
    # Positive controls pass via vendored shared core.
    assert vendored_mod.check_license_accuracy("README.md", "`foxglove-cli` 1.0.28 is Apache-2.0 licensed.") == []
    assert vendored_mod.check_license_accuracy("README.md", "`worldflux-cli` is Apache-2.0.")
    for ok_hist in (f"`wflux accept` was introduced in v{older}.", f"In v{older}, output schema changed."):
        assert vendored_mod.check_stale_cli_versions("README.md", ok_hist, ver, strict_all_versions=True) == [], ok_hist
    assert vendored_mod.check_stale_cli_versions("README.md", f"Version {older} adds legacy checks.", ver, strict_all_versions=True) == []
    assert vendored_mod.check_stale_cli_versions("README.md", f"Install worldflux-cli {prev} today.", ver, strict_all_versions=True)
    assert vendored_mod.check_honesty_and_privacy("README.md", "WorldFlux does not guarantee safety.") == []

    shared_script = REPO_ROOT.parent / "worldflux-cli/scripts/verify_doc_truth.py"
    if shared_script.is_file():
        assert (REPO_ROOT / "scripts/_verify_doc_truth_shared.py").read_bytes() == shared_script.read_bytes()


def test_vendored_shared_action_paraphrases_report_exits_and_sigpipe_fix(tmp_path: Path) -> None:
    """Verify Action paraphrases, report.py AST exit fallback, ignore directives, missing shared guard, and tar drain."""
    import importlib.util
    import shutil
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "verify_doc_truth.py"
    truth = _live_action_truth()
    live_tag = truth["live_tag"]
    orig_rm = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    # 1. Paraphrased misstatements fail even with zero siblings.
    fake = tmp_path / "action_r25"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        orig_rm
        + "\n\nSupports 9 ROS 2 CDR schemas.\n"
        + "The action supports 9 modes.\n"
        + "`hz` defaults to `60`.\n"
        + "Use `worldflux/safety-gate-action@v9.9.9`.\n"
        + "<!-- doc-truth-ignore[version]: -->\n"
    )
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    for needle in (
        "claims 9 ROS 2 CDR schemas",
        "claims 9 action modes",
        "`hz` default claims `60`",
        "inconsistent full action tag pins",
        "doc-truth-ignore requires a descriptive reason",
    ):
        assert needle in proc.stderr, f"missing {needle!r} in:\n{proc.stderr}"

    # 2. Legitimate prose + reason-required ignore directive pass cleanly.
    ok_fake = tmp_path / "action_r25_ok"
    (ok_fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, ok_fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", ok_fake / ".github/workflows/ci-example.yml")
    ok_rm = (
        orig_rm
        + f"\n\nMode `lineage` was added in action {live_tag}.\n"
        + "Use `worldflux/safety-gate-action@v9.9.9`. <!-- doc-truth-ignore[version]: illustrative placeholder tag -->\n"
    )
    (ok_fake / "README.md").write_text(ok_rm, encoding="utf-8")
    ok_proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(ok_fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True, text=True, check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

    # 3. report.py AST fallback catches INCOMPLETE (5) even with ZERO siblings and worldflux_cli blocked.
    spec = importlib.util.spec_from_file_location("action_verify_doc_truth_r25", script)
    assert spec is not None and spec.loader is not None
    action_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = action_mod
    spec.loader.exec_module(action_mod)
    rep_exits = action_mod._extract_report_py_exit_codes(REPO_ROOT / "report.py")
    assert rep_exits["lineage_INCOMPLETE"] == 3, rep_exits
    assert rep_exits["accept_INCOMPLETE"] == 3, rep_exits
    assert rep_exits["conversion_INCOMPLETE"] == 3, rep_exits
    no_cli_rm = orig_rm.replace("INCOMPLETE (3)", "INCOMPLETE (5)", 1)
    assert no_cli_rm != orig_rm
    (ok_fake / "README.md").write_text(no_cli_rm, encoding="utf-8")
    blocker = (
        "import sys; sys.meta_path.insert(0, type('B', (), {'find_spec': lambda self, n, *a: (_ for _ in ()).throw(ModuleNotFoundError(n)) if n.startswith('worldflux_cli') else None})()); "
        f"import runpy; sys.argv = [{str(script)!r}, '--root', {str(ok_fake)!r}, '--siblings-parent', {str(tmp_path / 'empty')!r}]; "
        f"runpy.run_path({str(script)!r}, run_name='__main__')"
    )
    blk_proc = subprocess.run([sys.executable, "-E", "-s", "-B", "-c", blocker], capture_output=True, text=True, check=False)
    assert blk_proc.returncode == 1, blk_proc.stdout + blk_proc.stderr
    assert "INCOMPLETE exit claims 5" in blk_proc.stderr, blk_proc.stderr

    # 4. Missing vendored shared module fails closed in both verify_doc_truth.py and pre-commit.
    del_repo = tmp_path / "action_r25_del"
    shutil.copytree(REPO_ROOT, del_repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    _git_init(del_repo)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=del_repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=del_repo, check=True)
    subprocess.run(["git", "add", "."], cwd=del_repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=del_repo, check=True)
    subprocess.run(["git", "rm", "-q", "scripts/_verify_doc_truth_shared.py"], cwd=del_repo, check=True)
    del_pc = subprocess.run([str(del_repo / ".githooks/pre-commit")], cwd=del_repo, capture_output=True, text=True, check=False)
    assert del_pc.returncode == 1, del_pc.stdout + del_pc.stderr
    assert "_verify_doc_truth_shared.py" in del_pc.stderr, del_pc.stderr

    # 5. Pre-push hook drains stdin after tar (SIGPIPE rc=141 fix).
    pp_txt = (REPO_ROOT / ".githooks/pre-push").read_text(encoding="utf-8")
    assert "cat >/dev/null" in pp_txt
    assert 'git archive "$sha" | tar -x' not in pp_txt


def test_dirty_sibling_workbench_isolation_unpinned_ref_and_protocol_limit(tmp_path: Path) -> None:
    """Verify dirty sibling browser limit never blocks commit/push, @main fails, and 256 MiB MCAP cap is enforced."""
    import shutil
    import subprocess
    import sys

    truth = _live_action_truth()
    live_tag = truth["live_tag"]
    script = REPO_ROOT / "scripts/verify_doc_truth.py"
    orig_rm = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    # 1. @main ref and mutated 256 MiB -> 128 MiB input limit per MCAP fail closed.
    fake = tmp_path / "action_ref_proto"
    (fake / ".github/workflows").mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh", "LICENSE"):
        shutil.copyfile(REPO_ROOT / fname, fake / fname)
    shutil.copyfile(REPO_ROOT / ".github/workflows/ci-example.yml", fake / ".github/workflows/ci-example.yml")
    bad_rm = (
        orig_rm.replace("256 MiB input limit per MCAP", "128 MiB input limit per MCAP", 1)
        + "\nUse `worldflux/safety-gate-action@main`.\n"
    )
    assert "128 MiB input limit per MCAP" in bad_rm
    (fake / "README.md").write_text(bad_rm, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(script), "--root", str(fake), "--siblings-parent", str(tmp_path / "empty"), "--require-cli"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "unpinned or invalid action ref '@main'" in proc.stderr, proc.stderr
    assert "input_contract_max_mib claims 128 MiB" in proc.stderr, proc.stderr

    # 2. Dirty uncommitted MAX_BROWSER_ROLLOUT_BYTES in sibling worldflux-data must NOT block Action pre-commit/pre-push.
    parent = tmp_path / "ws_dirty_wb"
    repo = parent / "safety-gate-action"
    sib_data = parent / "worldflux-data"
    remote = tmp_path / "remote.git"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    wb_dir = sib_data / "landing-page/app/audit"
    wb_dir.mkdir(parents=True)
    wb_file = wb_dir / "audit-workbench.tsx"
    wb_file.write_text("export const MAX_BROWSER_ROLLOUT_BYTES = 128 * 1024 * 1024;\n", encoding="utf-8")
    act_sub = sib_data / "integrations/github-safety-action"
    act_sub.mkdir(parents=True)
    for fname in ("action.yml", "report.py", "lineage.sh"):
        shutil.copyfile(REPO_ROOT / fname, act_sub / fname)
    _git_init(sib_data)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=sib_data, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=sib_data, check=True)
    subprocess.run(["git", "add", "."], cwd=sib_data, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "clean wb"], cwd=sib_data, check=True)
    wb_file.write_text("export const MAX_BROWSER_ROLLOUT_BYTES = 200 * 1024 * 1024;\n", encoding="utf-8")

    _git_init(repo)
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "tag", live_tag], cwd=repo, check=True)
    pc = subprocess.run([str(repo / ".githooks/pre-commit")], cwd=repo, capture_output=True, text=True, check=False)
    assert pc.returncode == 0, pc.stdout + pc.stderr
    pp = subprocess.run(["git", "push", str(remote), "main"], cwd=repo, capture_output=True, text=True, check=False)
    assert pp.returncode == 0, pp.stdout + pp.stderr


def test_prose_min_cli_version_and_ci_shared_parity_step(tmp_path: Path) -> None:
    import shutil
    import subprocess
    import sys

    yml_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    m = re.search(r'echo "::error::accept requires worldflux-cli >=(\d+\.\d+\.\d+),<\d+\.\d+\.\d+"', yml_text)
    assert m is not None
    accept_min = m.group(1)
    maj, min_, pat = (int(x) for x in accept_min.split("."))
    lower_ver = f"{maj}.{max(0, min_ - 1)}.0" if min_ > 0 else f"{max(1, maj - 1)}.0.{pat}"
    assert lower_ver != accept_min

    clone = tmp_path / "action_prose_min"
    shutil.copytree(REPO_ROOT, clone, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    rm_path = clone / "README.md"
    orig_rm = rm_path.read_text(encoding="utf-8")
    bad_rm = orig_rm.replace(
        f"Use `mode: accept` with CLI {accept_min} or later",
        f"Use `mode: accept` with CLI {lower_ver} or later",
        1,
    )
    assert bad_rm != orig_rm
    rm_path.write_text(bad_rm, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(clone / "scripts/verify_doc_truth.py")],
        cwd=clone,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert f"prose for `mode: accept` claims CLI {lower_ver} or later" in proc.stderr, proc.stderr

    ci_txt = (REPO_ROOT / ".github/workflows/ci-example.yml").read_text(encoding="utf-8")
    assert "scripts/_verify_doc_truth_shared.py" in ci_txt
    assert "worldflux/worldflux-cli" in ci_txt
    assert "shared truth mismatch" in ci_txt
