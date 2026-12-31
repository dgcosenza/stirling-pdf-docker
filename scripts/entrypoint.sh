#!/usr/bin/env bash
# Hardened container entrypoint for dgcosenza/stirling-pdf.
# - Default (REQUIRE_LOGIN unset/false): exec /scripts/init.sh directly with zero overhead.
# - Opt-in (REQUIRE_LOGIN=true|1): bind Stirling-PDF strictly to 127.0.0.1:8081 and
#   supervise both Stirling-PDF and the built-in Rust Argon2id gate (/usr/local/bin/stirling-auth-gate)
#   on 0.0.0.0:${SERVER_PORT:-8080}.

set -euo pipefail

if [ "${1:-}" = "--hash-password" ]; then
  exec /usr/local/bin/stirling-auth-gate --hash-password
fi

require_login="$(printf '%s' "${REQUIRE_LOGIN:-false}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [ "${require_login}" != "true" ] && [ "${require_login}" != "1" ]; then
  exec /scripts/init.sh "$@"
fi

gate_port="${SERVER_PORT:-8080}"
case "${gate_port}" in
  ''|*[!0-9]*)
    echo "[entrypoint] ERROR: invalid SERVER_PORT '${gate_port}'" >&2
    exit 1
    ;;
esac

upstream_port="${AUTH_GATE_UPSTREAM_PORT:-8081}"
if [ "${upstream_port}" = "${gate_port}" ]; then
  upstream_port="8082"
fi

# Fail fast on missing/invalid auth configuration before starting the JVM.
LISTEN_ADDR="0.0.0.0:${gate_port}" \
UPSTREAM_URL="http://127.0.0.1:${upstream_port}" \
  /usr/local/bin/stirling-auth-gate --check-config

GATE_PID=""
STIRLING_PID=""
SHUTTING_DOWN=0

stop_children() {
  SHUTTING_DOWN=1
  if [ -n "${GATE_PID}" ] && kill -0 "${GATE_PID}" 2>/dev/null; then
    kill -TERM "${GATE_PID}" 2>/dev/null || true
  fi
  if [ -n "${STIRLING_PID}" ] && kill -0 "${STIRLING_PID}" 2>/dev/null; then
    kill -TERM "${STIRLING_PID}" 2>/dev/null || true
  fi
}

trap 'stop_children' TERM INT

LISTEN_ADDR="0.0.0.0:${gate_port}" \
UPSTREAM_URL="http://127.0.0.1:${upstream_port}" \
  /usr/local/bin/stirling-auth-gate &
GATE_PID=$!

# Strip auth-gate secrets from the Stirling-PDF JVM child environment (defense in depth).
env \
  -u PASSWORD \
  -u PASSWORD_FILE \
  -u PASSWORD_HASH \
  -u PASSWORD_HASH_FILE \
  -u SESSION_SECRET \
  -u SESSION_SECRET_FILE \
  -u USERNAME \
  -u USERNAME_FILE \
  -u AUTH_USER_EMAIL \
  -u AUTH_USER_EMAIL_FILE \
  -u STIRLING_AUTH_EMAIL \
  -u STIRLING_AUTH_EMAIL_FILE \
  -u AUTH_WEBAUTHN_RP_ID \
  -u STIRLING_AUTH_RP_ID \
  -u AUTH_WEBAUTHN_ORIGIN \
  -u STIRLING_AUTH_ORIGIN \
  -u AUTH_TITLE \
  -u AUTH_SUBTITLE \
  SERVER_ADDRESS="127.0.0.1" \
  SERVER_PORT="${upstream_port}" \
  /scripts/init.sh "$@" &
STIRLING_PID=$!

exit_code=0
wait -n "${GATE_PID}" "${STIRLING_PID}" || exit_code=$?

if [ "${SHUTTING_DOWN}" -eq 1 ]; then
  wait "${GATE_PID}" 2>/dev/null || true
  wait "${STIRLING_PID}" 2>/dev/null || true
  exit 0
fi

if ! kill -0 "${GATE_PID}" 2>/dev/null; then
  echo "[entrypoint] ERROR: stirling-auth-gate exited unexpectedly (code=${exit_code}); shutting down Stirling-PDF." >&2
else
  echo "[entrypoint] ERROR: Stirling-PDF exited unexpectedly (code=${exit_code}); shutting down stirling-auth-gate." >&2
fi

stop_children
wait "${GATE_PID}" 2>/dev/null || true
wait "${STIRLING_PID}" 2>/dev/null || true

if [ "${exit_code}" -eq 0 ]; then
  exit 1
fi
exit "${exit_code}"
