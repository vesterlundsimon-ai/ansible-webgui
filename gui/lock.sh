#!/bin/bash
# Rebuild the pinned requirement files. Needs uv (https://docs.astral.sh/uv/).
set -euo pipefail
cd "$(dirname "$0")"
uv pip compile -q --upgrade --python-version 3.12 --generate-hashes pyproject.toml -o requirements-web.txt
uv pip compile -q --upgrade --python-version 3.12 --generate-hashes --extra worker pyproject.toml -o requirements-worker.txt
