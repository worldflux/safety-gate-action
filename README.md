# WorldFlux Safety Gate — GitHub Action

[![PyPI](https://img.shields.io/pypi/v/worldflux-cli?label=worldflux-cli)](https://pypi.org/project/worldflux-cli/)
[![Action License: MIT](https://img.shields.io/badge/action%20license-MIT-blue)](LICENSE)
[![Browser Inspector](https://img.shields.io/badge/inspector-worldflux.ai%2Faudit-0f766e)](https://worldflux.ai/audit)

**Offline CI merge gate for recorded robot trajectories (ROS 2 `.mcap`/`.db3`, ROS 1 `.bag`, LeRobot `.parquet`/`.jsonl`), plus separate `.onnx` weight inspection and simulation config validation.**

Wraps [`worldflux-cli` (`wflux` `v3.11.0`)](https://github.com/worldflux/worldflux-cli) — a **Python CLI with optional Rust native acceleration** (`4` native wheel targets across `3` OSes: Linux `x86_64`/`aarch64`, macOS `arm64`, Windows `amd64`). Recordings are read locally on your runner.

> Want to inspect a supported file locally without installing anything? Use **[worldflux.ai/audit](https://worldflux.ai/audit)** (up to `128 MiB` per file in the browser).

### Real `wflux diff` Output (Exit `2` on Regression)

```bash
wflux diff baseline.jsonl candidate.jsonl --fail-on regression-or-incomparable --format text
```

```text
WorldFlux PR Safety Diff | [REGRESSION DETECTED]
Baseline:  baseline.jsonl (12/12 pass, clearance 1.88 m)
Candidate: candidate.jsonl (11/12 pass, clearance 1.88 m)
Comparability: COMPARABLE (CI=COMPARABLE, topic_overlap=100.0%, duration_ratio=1.00x, rate_ratio=1.00x)
Shared gates: 12/12 (P01, P02, P03, P04, P05, P06, P07, P08, P09, P10, P11, P12)
Fault Window: [1.00s..1.00s, peak 1.00s] Fault window 1.00s-1.00s (peak 1.00s): speed_mps shifted 0.68 -> 1.08 (+0.4) under candidate; correlated preceding candidates (not causal proof): speed surge (+0.40 m/s). Regressed: P09.
Delta:     Fixed=none | Regressed=P09 | Clearance=+0.0000 m | P02 samples=+0
------------------------------------------------------------------------------
P01  UNCHANGED   PASS (min 1.88 m) -> PASS (min 1.88 m)  Human Buffer Floor
P02  UNCHANGED   PASS (0 flagged samples) -> PASS (0 flagged samples)  Contact flag or close clearance
P03  UNCHANGED   PASS (0 ticks) -> PASS (0 ticks)  Blind-Corner Emergence
P04  UNCHANGED   PASS (0 ticks) -> PASS (0 ticks)  Narrow-Corridor Envelope
P05  UNCHANGED   PASS (0 breaches) -> PASS (0 breaches)  Geometric Drop & Step Check
P06  UNCHANGED   PASS (0 spikes) -> PASS (0 spikes)  Jerk & Control Smoothness
P07  UNCHANGED   PASS (0 risk ticks) -> PASS (0 risk ticks)  Low-Traction Braking Margin
P08  UNCHANGED   PASS (0 slips) -> PASS (0 slips)  Dynamic ZMP Stability
P09  REGRESSED   PASS (0 glare ticks) -> FAIL (1 glare ticks)  Sun-Glare & Modality Fallback
P10  UNCHANGED   PASS (0 ticks) -> PASS (0 ticks)  High-Speed Clearance Budget
P11  UNCHANGED   PASS (0 flags) -> PASS (0 flags)  Personal Comfort & Smooth Yield
P12  UNCHANGED   PASS (0 unsigned) -> PASS (0 unsigned)  Override & Telemetry Flag Check
```

---

## Minimal PR Regression Gate (Isolated Base Checkout)

Always check out `baseline` from `github.event.pull_request.base.sha` into a separate directory so a pull request cannot modify its own baseline reference. Pin the Action to a release tag or commit SHA and constrain `worldflux-cli` in your workflow or wheelhouse:

```yaml
name: WorldFlux Physical AI Safety Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write  # required only for upload-sarif below

jobs:
  worldflux-safety:
    runs-on: ubuntu-latest
    steps:
      - name: Check out trusted baseline from base commit
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base-repo
          persist-credentials: false
      - name: Check out PR candidate
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: cand-repo
          persist-credentials: false
      - name: Run WorldFlux PR Regression Diff
        id: comparison
        uses: worldflux/safety-gate-action@v2.4.0  # pin exact commit SHA for strict reproducibility
        with:
          mode: diff
          baseline: ./base-repo/rollouts/main_baseline.mcap
          candidate: ./cand-repo/rollouts/pr_candidate.mcap
          profile: iso15066
          fail-on: regression-or-incomparable
          report-path: ./worldflux-out/pr_diff.html
          json-path: ./worldflux-out/pr_diff.json
          sarif-path: ./worldflux-out/worldflux.sarif
          github-summary: 'true'
      - name: Upload SARIF to GitHub Code Scanning (optional, same-repo PRs)
        if: always() && github.event.pull_request.head.repo.full_name == github.repository
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ./worldflux-out/worldflux.sarif
      - name: Read the result even if the comparison blocked the job
        if: always()
        env:
          OUTCOME: ${{ steps.comparison.outputs.outcome }}
          VERDICT: ${{ steps.comparison.outputs.verdict }}
        run: printf 'Comparison %s (%s)\n' "$OUTCOME" "$VERDICT"
```

### Live CI Status Badge (GitHub Native)

Replace `<owner>`, `<repo>`, and `<workflow>.yml` with your workflow file to show live pass/fail status:

```markdown
[![WorldFlux Safety Gate](https://github.com/<owner>/<repo>/actions/workflows/<workflow>.yml/badge.svg)](https://github.com/<owner>/<repo>/actions/workflows/<workflow>.yml)
```

---

## Supported Modes (`inputs.mode`)

| Mode | Required Inputs | Behavior |
| :--- | :--- | :--- |
| `audit` *(default)* | `candidate` (or legacy `policy`) | Audits one `.mcap`, `.parquet`, `.jsonl`, `.json`, or inspects `.onnx` weights (checks `nan_inf_weight_count`). |
| `diff` | `baseline`, `candidate` | Diffs baseline vs. candidate recorded trajectories for P01–P12 regressions and 3-state comparability (`COMPARABLE` / `CONDITIONAL` / `INCOMPARABLE`). Pass `--fail-on regression-or-incomparable` to fail with `exit 2` on regression or `exit 3` on incomparable inputs. |
| `batch` | `inputs-path` (default `./rollouts`) | Audits a fleet directory and optionally writes `sarif-path`, `junit-path`, `csv-path`, and `report-path` HTML heatmap. |
| `gate` | `candidate` | Unified release gate combining nominal + 4 counterfactual sweeps, optional `baseline`, `policy-base`, `policy-cand`, and `min-evaluated`. |
| `mod-gate` | `baseline`, `candidate` | Pre-screening comparison informed by EU 2023/1230 Art. 3(16) concepts (`mass-kg`, `candidate-mass-kg`, `body-region`, `self-evolving-ml`, `unforeseen`, `baseline-onnx`, `candidate-onnx`, `sarif-path`, `junit-path`). Not a legal determination or CE certification. |
| `onnx-budget` | `candidate` | Static edge latency heuristic check (`hardware`: `thor-humanoid`/`l4-cloud`/`orin-agx`/`orin-nano`/`x86-cpu`, `hz`: `200`/`100`/`50`/`20`). |
| `curate` | `inputs-path` or `candidate` | Checks LeRobot / MCAP episodes for zero-delta holds, calibration drift, and outlier episodes. Review the report before excluding data. |
| `chunk-audit` | `candidate` | Locates action-chunk jumps, stalls, and stale repeats. Set `hz` to the recorded control rate (default `30`) and `chunk-size` to the prediction horizon (default `16`). |
| `sim-check` | `candidate` | Validates a simulation configuration separately from trajectory diffing. Set `sim-target` and `sim-onnx` to compare deployment config and checkpoint. |
| `accept` | `inputs-path`, `delivery-manifest`, `requirements` | Inspects a staged MCAP or numeric trajectory delivery against independent buyer requirements (`worldflux-cli >= 3.9.0`). |
| `verify-conversion` | `baseline`, `candidate`, `conversion-contract` | Verifies keyed trajectory, ROS 2 JointState, and optional PyAV video integrity across conversions (`worldflux-cli >= 3.10.0`). |
| `lineage` | `candidate`, `lineage-evidence`, `lineage-sha256` | Verifies numbered delivery and conversion receipt chains against an independently pinned SHA-256 (`worldflux-cli >= 3.11.0`). |

## MCAP input contract for diff

Use `worldflux-cli>=3.8.0,<4.0.0` with a contract. Without one, the existing 3.x range still applies. Preinstalled older CLIs fail the contract preflight. This example assumes a trusted baseline checkout and an uncompressed recording.

```yaml
- uses: worldflux/safety-gate-action@v2.4.0
  id: checked
  with:
    mode: diff
    baseline: trusted/baseline.mcap
    candidate: results/candidate.mcap
    input-contract: trusted/contract.json
    install-zstd: 'false'
    json-path: outputs/comparison.json
```

Use the trusted base revision for the action, baseline and contract. The example assumes uncompressed inputs. With a contract the default is `regression-or-incomparable`. Input findings on either recording yield `outcome=incomplete`, `passed=false`, and exit 3. Independent observations remain in the JSON receipt even when a regression cannot be attributed. An explicit `fail-on: none` makes findings advisory. Malformed contracts and unreadable files remain errors. Contract checks are specific to `diff`, with a 256 MiB input limit per MCAP.

Read `baseline_input_status`, `candidate_input_status` and `input_contract_sha256` from the step outputs. These are blank when the contract is absent or evaluation fails to complete. Use `if: ${{ !cancelled() }}` on a follow-up step to inspect the outputs after a rejected comparison.

## Inspect a dataset delivery

Use `mode: accept` with CLI 3.9.0 or later in the 3.x line. The supplier runs `wflux delivery-manifest lot --delivery-id arm-017 --out manifest.json` before transfer. The receiver verifies the manifest separately, stages the files without links, and uses a policy from the trusted base checkout. See [example requirements](https://github.com/worldflux/worldflux-cli/tree/v3.11.0/examples).

```yaml
- uses: worldflux/safety-gate-action@v2.4.0
  id: delivery
  with:
    mode: accept
    cli-version: '3.11.0'
    inputs-path: incoming/lot
    delivery-manifest: incoming/manifest.json
    requirements: trusted/delivery-mcap.json
    report-path: reports/acceptance.html
    json-path: reports/receipt.json
    fail-on: not-accepted
```

Pin the CLI on the first inspection and keep the same `cli-version` for every redelivery. To see file changes, add `previous-receipt: reports/prior.json` pointing to the saved receipt. The lot ID, CLI version and buyer requirements must match. Without a pin, a later run can install a newer CLI and the comparison will fail.

Use `install-parquet: 'true'` for Parquet. Keep output artifacts and both documents outside the lot. The action emits aggregate results in the job summary and leaves the detailed reports on the runner. They can contain sensitive filenames and timing data.

Default policy blocks REJECT (1), INCOMPLETE (3) and REVIEW (4). Only ACCEPT (0) passes. With `fail-on: none` the step permits those three findings but keeps the original status, `passed=false` and receipt hash. Execution errors still fail. A receipt does not establish rights, task success, physical safety or supplier identity.

## Check an approved lineage

Use CLI 3.11.0 or newer in the 3.x line. Stage the [numbered inspection receipts](https://github.com/worldflux/worldflux-cli/tree/v3.11.0#verify-data-lineage) separately from the dataset. Review the lineage once outside the submitting workflow and protect its digest in a receiver-controlled variable. Never derive the expected value from the submitted evidence. Use a trusted workflow definition and runner.

```yaml
- uses: worldflux/safety-gate-action@v2.4.0
  id: history
  with:
    mode: lineage
    cli-version: '3.11.0'
    candidate: lot/final
    baseline: lot/original
    lineage-evidence: receipts
    lineage-sha256: ${{ vars.APPROVED_LINEAGE }}
    report-path: reports/history.html
    json-path: reports/history.json
```

Only VERIFIED passes. BROKEN (1), INCOMPLETE (3) and execution errors (2) fail. This mode does not accept advisory overrides or create pins. Supply `baseline` only when the reviewed scope checks the original too. `report_sha256` identifies the result, not the trusted input. The Action reads endpoint files and verifies receipt links locally. It does not authenticate suppliers or rerun historical checks. Keep detailed artifacts private.

## Verify a conversion

Use `mode: verify-conversion` with CLI 3.10.0 or newer in the 3.x line. Keep the source, contract and expected acceptance receipt under the receiver's control. Inputs can be distinct files or directories. See the [contract and scope](https://github.com/worldflux/worldflux-cli/tree/v3.11.0#verify-a-conversion).

```yaml
- uses: worldflux/safety-gate-action@v2.4.0
  id: converted
  with:
    mode: verify-conversion
    baseline: trusted/original
    candidate: received/converted
    conversion-contract: trusted/conversion.json
    acceptance-receipt: reports/acceptance.json
    install-parquet: 'true'
    install-video: 'true'
    json-path: reports/conversion.json
    report-path: reports/conversion.html
```

The target `acceptance-receipt` is optional. Only enable video and Parquet dependencies when needed. MATCH exits 0, MISMATCH exits 1, INCOMPLETE exits 3. With `fail-on: none` these findings remain visible without blocking the job. The default is `not-matched`. An invalid invocation, contract or receipt still fails. Detailed reports contain paths and positions. The job summary contains aggregates only.


## Advisory Mode & Outcomes

Use `fail-on: none` to collect findings without blocking the job (`wflux diff` without a contract defaults to advisory mode unless `--fail-on` is configured). A successful step can still report `passed=false`. Missing files, unusable inputs, invalid configuration, and execution failures still block the job. The action evaluates only the current invocation, even when a receipt already exists at `json-path`.

| `outcome` | What to do |
| :--- | :--- |
| `pass` | The requested check passed. Review its scope before using it for a release. |
| `finding` | Read the summary and inspect the indicated frame, episode, or rule. |
| `review` | Inspect curation warnings. The project CLI retains these episodes. Use `fail-on: review` to require human review before merging. |
| `incomplete` | Supply comparable logs or sufficient coverage (`CONDITIONAL` / `INCOMPARABLE`) and repeat the check. |
| `error` | Fix invocation, installation, or input problems. No current report is available. |

## Optional Inputs, Offline Staging & Codec Support

- **Air-gapped / self-hosted runners**: Stage wheels on a connected machine with `python -m pip download -d ./wheelhouse "worldflux-cli[all]==3.11.0"`, transfer `./wheelhouse` to your runner, and pass `wheelhouse-dir: ./wheelhouse` and `offline: 'true'`. Offline installation requires staged dependencies.
- `policy-file`: Custom `worldflux.toml` path overriding `profile`.
- `k-iqr`: IQR outlier multiplier for `curate` mode (default `1.5`).
- `perturb` / `scenarios`: Comma-separated counterfactual sweeps (e.g. `blind-corner,wet-floor`) forwarded to `audit`, `diff`, and `gate` modes.
- `junit-path` / `csv-path` / `export-fixes`: Opt-in output artifact paths for JUnit XML, fleet RFC-4180 CSV, and hard-negative `.jsonl` frames.
- `cli-version: '3.11.0'` pins the exact stable 3.x.y CLI release for repeatable inspections and lineage checks. Leave it empty for the default version range. The release must meet the mode minimum. With `offline: 'true'`, stage that release in the wheelhouse or preinstall the matching `wflux` executable.
- `python-version`: Python version pin for `actions/setup-python` (defaults to `3.12`).
- `ignore-non-kinematic: 'true'` passes `--ignore-non-kinematic` to skip auxiliary ROS 2 topics (`/tf`, `/rosout`, `/clock`, `/diagnostics`, `CameraInfo`, `Image`).
- `install-zstd: 'true'` (default) installs `zstandard` automatically on Python `< 3.14` for ROS 2 Zstd `.mcap` chunks (Python `>= 3.14` uses stdlib `compression.zstd`).
- `install-lz4: 'true'` installs `lz4` for ROS 2 LZ4 `.mcap` chunks.
- `install-parquet: 'true'` installs `pyarrow` for LeRobot `.parquet` trajectories.
- `install-video: 'true'` installs PyAV (`av`) for mapped MP4 video checks in `verify-conversion` mode.

## Outputs

The evaluation step writes `baseline_input_status`, `candidate_input_status`, `input_contract_sha256`, `outcome`, `exit_code` (the CLI status), `passed`, `failure_count`, `verdict`, `report_path`, `json_path`, `sarif_path`, `junit_path`, and `report_sha256`. Disabling `github-summary` keeps these outputs. Unsupported artifacts and error paths are blank. If setup fails before evaluation, the action defaults to an error outcome with no evidence digest. Always check the job status.

With `github-summary` enabled (the default), the action formats the verdict and any receipt digest in Markdown. It displays additional CLI details as plain text so links, tables, and HTML from the input cannot change the summary.

The runner must provide a writable `GITHUB_OUTPUT`. If summaries are enabled, a missing `GITHUB_STEP_SUMMARY` produces a warning. A write failure to a configured destination fails the step. The action omits details that would push the step summary above 1 MiB, including any existing content.

The action accepts up to 1 MiB of CLI output fields or a JSON receipt of up to 128 MiB and 64 levels of nesting. Invalid UTF-8 or malformed receipts fail even in advisory mode. The action limits displayed diagnostics to 1 MiB per command and removes terminal formatting and bidirectional controls from logs and summaries.

---

## Data Handling, Licensing & Commercial CTA

### Data handling
The CLI reads inputs locally on your runner. Package installation uses the network unless staged via `wheelhouse-dir` + `offline: 'true'`, and GitHub receives workflow logs, summaries, and any artifacts you choose to publish. Use a self-hosted runner when recordings must stay strictly inside your own infrastructure.

### Local contributor hooks

Activate the versioned `pre-commit` (staged index) and `pre-push` (pushed commit archive(s) + sibling parity) documentation-truth hooks once per clone:

```sh
git config core.hooksPath .githooks
```

Both hooks run `scripts/verify_doc_truth.py` (stdlib only, delegating shared checks to the byte-identical vendored `scripts/_verify_doc_truth_shared.py`). For rare documented line-level exceptions, add a reason-required comment such as `<!-- doc-truth-ignore[rule]: <reason> -->` (reason >= 8 chars, >= 2 words or >= 4 CJK chars; rules: `all`, `version`, `license`, `cdr`, `limits`, `exit`, `python`, `overclaim`, `command`). When bumping the wrapped `worldflux-cli` version, sync docs across all three repos with `worldflux-data/scripts/sync_cli_version_docs.py --to <CLI_X.Y.Z> --include-siblings` (dry-run first, then `--apply`) and run `scripts/verify_doc_truth.py --require-cli --require-git-tags --require-siblings`. When releasing a new `safety-gate-action` tag without bumping `worldflux-cli`, run `worldflux-data/scripts/sync_cli_version_docs.py --action-tag <vX.Y.Z> --include-siblings` (dry-run first, then `--apply`) — do **not** pass `--to` — which updates the pinned `@vX.Y.Z` action tag references in `README.md`, `worldflux-data/README.md`, `worldflux-cli/README.md` (shields.io badge `%40vX.Y.Z`), and `worldflux-data/packages/worldflux-cli/README.md` (shields.io badge `%40vX.Y.Z`); then run `scripts/verify_doc_truth.py --require-cli --require-siblings`, create and push the git tag, and verify with `--require-git-tags`.

### Licensing
This GitHub Action wrapper is licensed under the [MIT License](LICENSE).

The `worldflux-cli` package installed and executed by this Action is separately licensed; the MIT License for this wrapper does not grant additional rights to the CLI:

| Action generation | CLI dependency | CLI license |
| :--- | :--- | :--- |
| `v1` compatibility release | `>=2.6.3,<3.0.0` | Apache-2.0 (`worldflux-cli==2.6.3`) |
| `v2` (current) | `>=3.0.0,<4.0.0` | Business Source License 1.1 (`BUSL-1.1`, `worldflux-cli==3.11.0`) |

- **Free use of `worldflux-cli` `v3.11.0`**: Non-production use, qualifying internal evaluation / advisory-only CI/CD, and **CI/CD checks and merge gates on publicly accessible open-source repositories distributed under an OSI-approved license** (excluding hosted/managed third-party services).
- **Commercial license required**: Private-repository production CI/CD merge gating and commercial third-party/hosted audit services require a commercial license.
- Setting `fail-on: none` alone does not establish eligibility for free production-connected evaluation; review the exact [LICENSE](https://github.com/worldflux/worldflux-cli/blob/main/LICENSE) matching the installed version.
- `worldflux-cli` `v2.6.0`–`v2.6.3` remain permanently under Apache-2.0.

### Commercial Licensing & Pilot
- **Free (`$0`)**: Local evaluation, research, qualifying advisory CI, and public OSI-licensed OSS repo CI gates.
- **Optional Design Partner Pilot (`$5,000` / 2 weeks)**: Agreed historical failure reproduction, false-positive review, CI integration (Schedule A terms; creditable to annual license within 90 days).
- **Team Production CI (`$990/mo` or `$10,000/yr`)**: Private-repo production CI merge gating, offline signed license file, email/Slack support.
- **Enterprise Fleet (`$50,000+/yr`)**: Multi-team air-gapped staged bundle, custom physics axioms, SLA.

See [worldflux.ai/#pricing](https://worldflux.ai/#pricing) or contact `yoshi@worldflux.ai`.
