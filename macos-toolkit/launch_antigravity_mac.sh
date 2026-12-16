#!/usr/bin/env bash
set -euo pipefail

APP_PATH="${AGY_APP_PATH:-/Applications/Antigravity.app}"
MEM_LIMIT="${AGY_GOMEMLIMIT:-1536MiB}"

case "${1:-}" in
  --set-launchctl)
    launchctl setenv GOMEMLIMIT "${MEM_LIMIT}"
    echo "Set launchd session GOMEMLIMIT=${MEM_LIMIT} (applies to Dock/Spotlight launches until logout)."
    exit 0
    ;;
  --unset-launchctl)
    launchctl unsetenv GOMEMLIMIT
    echo "Unset launchd session GOMEMLIMIT."
    exit 0
    ;;
  --help|-h)
    cat <<'EOF'
Usage:
  ./launch_antigravity_mac.sh [extra Electron args...]
  ./launch_antigravity_mac.sh --set-launchctl
  ./launch_antigravity_mac.sh --unset-launchctl

Env overrides:
  AGY_APP_PATH    (default: /Applications/Antigravity.app)
  AGY_GOMEMLIMIT  (default: 1536MiB)
EOF
    exit 0
    ;;
esac

if [[ ! -d "${APP_PATH}" ]]; then
  echo "Antigravity.app not found at: ${APP_PATH}" >&2
  exit 1
fi

launchctl setenv GOMEMLIMIT "${MEM_LIMIT}" 2>/dev/null || true
export GOMEMLIMIT="${MEM_LIMIT}"

exec open -a "${APP_PATH}" --args --force-prefers-reduced-motion "$@"
