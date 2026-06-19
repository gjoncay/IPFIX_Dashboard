#!/usr/bin/env bash
# Launch the netflow dashboard. Runs incremental ingest, then starts Streamlit.
set -euo pipefail
cd "$(dirname "$0")"
PY=./.venv/bin/python
ST=./.venv/bin/streamlit
"$PY" ingest.py >/dev/null
exec "$ST" run app.py "$@"
