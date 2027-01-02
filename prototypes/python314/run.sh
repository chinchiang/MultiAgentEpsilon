#!/usr/bin/env bash
set -euo pipefail
unset PYTEST_ADDOPTS PYTEST_PLUGINS PYTHONPATH PYTHONHOME
if (( $# == 0 )); then
    status=0
    bash "$0" integration || status=$?
    bash "$0" mutation || status=$?
    exit "$status"
fi
if (( $# != 1 )) || [[ $1 != integration && $1 != mutation ]]; then
    echo '用法 / Usage: run.sh [integration|mutation]' >&2
    exit 2
fi
source_root=$PWD
repo=$(python3.14 -I prototypes/python314/compat.py)
cd "$repo"
echo "$repo"
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    echo "repo=$repo" >> "$GITHUB_OUTPUT"
fi
EPSILON_314_SUITE=$1 python3.14 -I scripts/bootstrap.py
python3.14 -I scripts/install_test_tools.py
if [[ $1 == mutation ]]; then
    exec .venv/bin/python -I prototypes/python314/reports.py mutation
fi
python3.14 -I scripts/check_docs.py
.venv/bin/ruff check --target-version py314 .
(cd "$source_root" && "$repo/.venv/bin/python" -m pytest -q prototypes/python314)
python3.14 -I scripts/build_runtime.py
python3.14 -I scripts/build_runtime.py --verify-inventory

trap 'python3.14 -I scripts/dev_db.py stop' EXIT
python3.14 -I scripts/dev_db.py start
.venv/bin/python -I prototypes/python314/reports.py integration
python3.14 -I scripts/dev_db.py stop
trap - EXIT
