"""Exercise the composite install step without contacting a package index."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def install(tmp_path, pin, *, actual="3.11.0", **inputs):
    step = next(
        s
        for s in ACTION["runs"]["steps"]
        if s["name"] == "Install worldflux-cli (wflux)"
    )
    values = {key: spec.get("default", "") for key, spec in ACTION["inputs"].items()}
    values.update({"cli-version": pin, "install-zstd": "false", **inputs})
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WF_", "GITHUB_"))}
    for key, expression in step["env"].items():
        if expression == "${{ github.action_path }}":
            env[key] = str(ROOT)
        else:
            env[key] = values[
                expression.removeprefix("${{ inputs.").removesuffix(" }}")
            ]
    stub = """
python() { printf '%s\\n' "$@" >> pip.args; }
wflux() { echo "wflux $INSTALLED_VERSION"; }
"""
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", stub + step["run"]],
        env={**env, "INSTALLED_VERSION": actual},
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize("wheelhouse", ["", "."])
def test_cli_version_pins_install(tmp_path, wheelhouse):
    result = install(
        tmp_path, "3.11.0", mode="accept", **{"wheelhouse-dir": wheelhouse}
    )
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "pip.args").read_text().splitlines()
    assert args[-1] == "worldflux-cli==3.11.0"
    assert ("--no-index" in args) == bool(wheelhouse)


@pytest.mark.parametrize(
    "pin",
    [
        "2.9.0",
        "4.0.0",
        "3.11",
        "3.11.0rc1",
        "3.11.0 ",
        "3.11.0\n",
        "3.11.0; exit 0",
        "3.$(id).0",
    ],
)
def test_invalid_cli_version_stops_before_pip(tmp_path, pin):
    result = install(tmp_path, pin)
    assert result.returncode == 2
    assert "cli-version" in result.stdout + result.stderr
    assert not (tmp_path / "pip.args").exists()


@pytest.mark.parametrize(
    ("mode", "extra", "pin", "minimum"),
    [
        ("diff", {"input-contract": "input.json"}, "3.7.9", "3.8.0"),
        ("accept", {}, "3.8.9", "3.9.0"),
        (
            "verify-conversion",
            {"baseline": "a", "candidate": "b", "conversion-contract": "c"},
            "3.9.9",
            "3.10.0",
        ),
        (
            "lineage",
            {"candidate": "a", "lineage-evidence": "b", "lineage-sha256": "a" * 64},
            "3.10.9",
            "3.11.0",
        ),
    ],
)
def test_cli_version_respects_mode_minimum(tmp_path, mode, extra, pin, minimum):
    result = install(tmp_path, pin, mode=mode, **extra)
    assert result.returncode == 2
    assert f">={minimum}" in result.stdout + result.stderr
    assert not (tmp_path / "pip.args").exists()
    assert (
        install(tmp_path, minimum, actual=minimum, mode=mode, **extra).returncode == 0
    )


@pytest.mark.parametrize("actual, expected", [("3.11.0", 0), ("3.11.1", 2)])
def test_offline_pin_checks_preinstalled_version(tmp_path, actual, expected):
    result = install(tmp_path, "3.11.0", actual=actual, offline="true")
    assert result.returncode == expected
    assert not (tmp_path / "pip.args").exists()
