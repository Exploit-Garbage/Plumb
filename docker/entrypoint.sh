#!/bin/sh
set -eu

WS="${PLUMB_WORKSPACE:-/workspace}"
mkdir -p "$WS"

case "${1:-}" in
  init)
    exec python3 /usr/local/bin/plumb-bootstrap --init-only
    ;;
  version|--version|-V)
    printf 'plumb-image commit=%s built_at=%s\n' "${PLUMB_IMAGE_COMMIT:-unknown}" "${PLUMB_IMAGE_BUILT_AT:-unknown}"
    python3 -c "import importlib.metadata, sqlite3; print('plumb=' + importlib.metadata.version('plumb') + ' sqlite=' + sqlite3.sqlite_version)"
    codex --version
    exit 0
    ;;
  bash|sh|/bin/sh|/bin/bash)
    exec "$@"
    ;;
  --help|-h)
    exec plumb --help
    ;;
esac

# Always sync /workspace/plumb.json (when env vars are given) and restore persisted SSH known_hosts
python3 /usr/local/bin/plumb-bootstrap

case "${1:-}" in
  api)
    shift
    exec uvicorn plumb.api.app:app --host 0.0.0.0 --port "${PLUMB_API_PORT:-8000}" "$@"
    ;;
  plumb)
    shift
    exec plumb --workspace "$WS" "$@"
    ;;
  *)
    exec plumb --workspace "$WS" "$@"
    ;;
esac
