#!/usr/bin/env bash
# Common preflight for install and execution.
set -euo pipefail
export PYTHONUTF8=1

# Keep untrusted diagnostics in one stream between the runner's stop/resume
# markers. A failed log filter is an action error, never a CLI finding.
wf_run_logged() {
  local marker
  local -a codes=(0 0)
  marker="$(command python -I -c 'import secrets; print(secrets.token_hex(32), end="")')" || exit 2
  printf '::stop-commands::%s\n' "$marker"
  "$@" 2>&1 | command python -I -X utf8 "${GITHUB_ACTION_PATH:-$WF_ACTION_PATH}/report.py" --diagnostics \
    || codes=("${PIPESTATUS[@]}")
  printf '\n::%s::\n' "$marker"
  if [ "${codes[1]}" != 0 ]; then
    echo "::error::Could not process WorldFlux diagnostics." >&2
    exit 2
  fi
  return "${codes[0]}"
}

# Missing optional flags retain their defaults. A misspelling of offline
# must never fall through to an online install.
for flag in WF_OFFLINE WF_INSTALL_ZSTD WF_INSTALL_LZ4 WF_INSTALL_PARQUET WF_INSTALL_VIDEO \
            WF_IGNORE_NK WF_SELF_EVOLVING WF_UNFORESEEN WF_GH_SUMMARY; do
  case "${!flag-}" in
    true|false|'') ;;
    *) printf '::error::%s must be true or false\n' "$flag"; exit 2 ;;
  esac
done

if [ -n "${WF_INPUT_CONTRACT:-}" ]; then
  if [ "${WF_MODE:-}" != diff ]; then
    echo "::error::input-contract requires mode=diff"
    exit 2
  fi
  if [[ "$WF_INPUT_CONTRACT" =~ ^[[:space:]]+$ || "$WF_INPUT_CONTRACT" == *$'\n'* || "$WF_INPUT_CONTRACT" == *$'\r'* ]]; then
    echo "::error::input-contract cannot be whitespace or contain line breaks"
    exit 2
  fi
fi

if [ "${WF_MODE:-}" = verify-conversion ]; then
  for arg in "${WF_BASELINE:-}" "${WF_CANDIDATE:-}" "${WF_CONVERSION:-}" "${WF_ACCEPTANCE:--}"; do
    if [[ -z "$arg" || "$arg" =~ ^[[:space:]]+$ || "$arg" == *$'\n'* || "$arg" == *$'\r'* ]]; then
      echo "::error::verify-conversion requires nonblank single-line paths for baseline, candidate, conversion-contract and any acceptance-receipt"
      exit 2
    fi
  done
elif [ -n "${WF_CONVERSION:-}${WF_ACCEPTANCE:-}" ]; then
  echo "::error::conversion-contract and acceptance-receipt require mode=verify-conversion"
  exit 2
fi

if [[ "${WF_MODE:-}" == lineage ]]; then
  if [[ ! "${WF_PIN:-}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "::error::lineage requires a trusted lowercase lineage-sha256"
    exit 2
  fi
  for arg in "${WF_CANDIDATE:-}" "${WF_EVIDENCE:-}" "${WF_BASELINE:--}"; do
    if [[ -z "$arg" || "$arg" =~ ^[[:space:]]+$ || "$arg" == *$'\n'* || "$arg" == *$'\r'* ]]; then
      echo "::error::lineage requires candidate, lineage-evidence and single-line paths"
      exit 2
    fi
  done
  if [[ -n "${WF_FAIL_ON:-}" && "$WF_FAIL_ON" != not-verified ]]; then
    echo "::error::lineage only supports fail-on=not-verified"
    exit 2
  fi
elif [[ -n "${WF_EVIDENCE:-}${WF_PIN:-}" ]]; then
  echo "::error::lineage-evidence and lineage-sha256 require mode=lineage"
  exit 2
fi
