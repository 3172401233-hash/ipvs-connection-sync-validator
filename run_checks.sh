#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 -m compileall -q ipvs_sync_validator tests
python3 -m unittest discover -s tests -v
python3 -m ipvs_sync_validator acceptance --output artifacts/acceptance-report.json --packets 1000000
