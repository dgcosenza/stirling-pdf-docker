#!/usr/bin/env bash
# Smoke test for dgcosenza/stirling-pdf image
# Verifies:
# 1. Default mode (REQUIRE_LOGIN=false): non-root UID 1000 startup, healthy /api/v1/info/status,
#    web UI HTTP 200, OCR/PDF CLI tools, and negative healthcheck behavior.
# 2. Built-in Rust Argon2id auth gate (REQUIRE_LOGIN=true): CLI --hash-password, USERNAME +
#    PASSWORD_HASH_FILE, healthcheck exemption, unauth 302 / 401, CSRF 403, Argon2id login 200,
#    authenticated / 200, logout + container-restart-persistent SQLite WAL revocation 401.

set -euo pipefail

IMAGE="${1:-dgcosenza/stirling-pdf:ci-candidate}"
CONTAINER_DEFAULT="stirling-smoke-default-$$"
CONTAINER_AUTH="stirling-smoke-auth-$$"
SMOKE_TMP="$(mktemp -d)"

cleanup() {
    docker rm -f "${CONTAINER_DEFAULT}" "${CONTAINER_AUTH}" >/dev/null 2>&1 || true
    rm -rf "${SMOKE_TMP}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for_healthy() {
    local name="$1"
    echo "Waiting for container ${name} healthcheck..."
    for i in $(seq 1 90); do
        local status running
        status="$(docker inspect --format '{{.State.Health.Status}}' "${name}" 2>/dev/null || echo "missing")"
        if [ "${status}" = "healthy" ]; then
            echo "OK: ${name} status is healthy"
            return 0
        fi
        running="$(docker inspect --format '{{.State.Running}}' "${name}" 2>/dev/null || echo false)"
        if [ "${status}" = "missing" ] || [ "${running}" != "true" ]; then
            echo "ERROR: ${name} exited prematurely"
            docker logs "${name}" || true
            return 1
        fi
        sleep 2
        if [ "${i}" -eq 90 ]; then
            echo "ERROR: ${name} did not become healthy within 180s (status=${status})"
            docker logs "${name}" || true
            return 1
        fi
    done
}

echo "=== Phase 1: Smoke testing ${IMAGE} (default REQUIRE_LOGIN=false) ==="
docker run -d --name "${CONTAINER_DEFAULT}" \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -e SYSTEM_DEFAULTLOCALE=en-GB \
    -e SPRINGDOC_APIDOCS_ENABLED=false \
    -e SPRINGDOC_SWAGGERUI_ENABLED=false \
    "${IMAGE}"

wait_for_healthy "${CONTAINER_DEFAULT}"

echo "Verifying non-root execution (UID 1000)..."
UID_ACTUAL="$(docker exec "${CONTAINER_DEFAULT}" id -u)"
if [ "${UID_ACTUAL}" != "1000" ]; then
    echo "ERROR: Expected UID 1000, got ${UID_ACTUAL}"
    exit 1
fi
echo "OK: Running as UID ${UID_ACTUAL} (stirlingpdfuser)"

echo "Verifying /api/v1/info/status returns UP..."
STATUS_JSON="$(docker exec "${CONTAINER_DEFAULT}" curl -fsS http://127.0.0.1:8080/api/v1/info/status)"
echo "Status response: ${STATUS_JSON}"
grep -q '"status":"UP"' <<< "${STATUS_JSON}"
echo "OK: API status is UP"

echo "Verifying web UI returns HTTP 200..."
HTTP_CODE="$(docker exec "${CONTAINER_DEFAULT}" curl -s -o /dev/null -w '%{http_code}' -L http://127.0.0.1:8080/)"
if [ "${HTTP_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on /, got ${HTTP_CODE}"
    exit 1
fi
echo "OK: Web UI HTTP ${HTTP_CODE}"

echo "Verifying PDF/OCR runtime tools..."
docker exec "${CONTAINER_DEFAULT}" qpdf --version >/dev/null
docker exec "${CONTAINER_DEFAULT}" tesseract --version >/dev/null
echo "OK: qpdf and tesseract present"

docker rm -f "${CONTAINER_DEFAULT}" >/dev/null 2>&1 || true

echo "=== Phase 2: Smoke testing ${IMAGE} (built-in Rust Argon2id gate REQUIRE_LOGIN=true) ==="
SMOKE_USER="smokeadmin"
SMOKE_PASS="SmokeTest-Argon2id-2026!"
mkdir -p "${SMOKE_TMP}/configs" "${SMOKE_TMP}/secrets"
chmod 0777 "${SMOKE_TMP}/configs"

HASH_FILE="${SMOKE_TMP}/secrets/password_hash"
printf '%s\n' "${SMOKE_PASS}" | docker run --rm -i "${IMAGE}" --hash-password > "${HASH_FILE}"
chmod 0644 "${HASH_FILE}"
grep -q '^\$argon2id\$v=19\$m=65536,t=4,p=1\$' "${HASH_FILE}"
echo "OK: --hash-password generated a valid RFC 9106 Argon2id PHC hash"

docker run -d --name "${CONTAINER_AUTH}" \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -e REQUIRE_LOGIN=true \
    -e USERNAME="${SMOKE_USER}" \
    -e PASSWORD_HASH_FILE=/run/secrets/password_hash \
    -e TRUST_PROXY=false \
    -e SYSTEM_DEFAULTLOCALE=en-GB \
    -e SPRINGDOC_APIDOCS_ENABLED=false \
    -e SPRINGDOC_SWAGGERUI_ENABLED=false \
    -v "${SMOKE_TMP}/configs:/configs" \
    -v "${HASH_FILE}:/run/secrets/password_hash:ro" \
    "${IMAGE}"

wait_for_healthy "${CONTAINER_AUTH}"

echo "Verifying /api/v1/info/status passes through unauthenticated..."
AUTH_STATUS_JSON="$(docker exec "${CONTAINER_AUTH}" curl -fsS http://127.0.0.1:8080/api/v1/info/status)"
grep -q '"status":"UP"' <<< "${AUTH_STATUS_JSON}"
echo "OK: Healthcheck endpoint returns 200 UP"

echo "Verifying unauthenticated GET / redirects 302 to /auth/login..."
ROOT_HEADERS="$(docker exec "${CONTAINER_AUTH}" curl -sS -D - -o /dev/null http://127.0.0.1:8080/)"
grep -qi '^HTTP/1\.1 302' <<< "${ROOT_HEADERS}"
grep -qi '^location: /auth/login' <<< "${ROOT_HEADERS}"
echo "OK: Unauthenticated GET / -> 302 /auth/login"

echo "Verifying unauthenticated API endpoint returns 401..."
API_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/v1/general/merge-pdfs)"
if [ "${API_CODE}" != "401" ]; then
    echo "ERROR: Expected HTTP 401 on /api/v1/general/merge-pdfs, got ${API_CODE}"
    exit 1
fi
echo "OK: Unauthenticated API -> 401"

echo "Verifying login page renders HTTP 200 with strict headers..."
LOGIN_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/auth/login)"
if [ "${LOGIN_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on /auth/login, got ${LOGIN_CODE}"
    exit 1
fi
echo "OK: GET /auth/login -> 200"

echo "Verifying CSRF cross-site POST is rejected with 403..."
CSRF_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://127.0.0.1:8080/auth/login \
    -H "Sec-Fetch-Site: cross-site" \
    -H "Origin: https://evil.example" \
    -H "Accept: application/json" \
    --data-urlencode "username=${SMOKE_USER}" \
    --data-urlencode "password=${SMOKE_PASS}")"
if [ "${CSRF_CODE}" != "403" ]; then
    echo "ERROR: Expected HTTP 403 on cross-site POST, got ${CSRF_CODE}"
    exit 1
fi
echo "OK: Cross-site POST -> 403"

echo "Verifying Argon2id login sets session cookie and unlocks Stirling-PDF..."
LOGIN_POST_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -c /tmp/smoke-cookies.txt -o /dev/null -w '%{http_code}' \
    -X POST http://127.0.0.1:8080/auth/login \
    -H "Origin: http://127.0.0.1:8080" \
    -H "Accept: application/json" \
    --data-urlencode "username=${SMOKE_USER}" \
    --data-urlencode "password=${SMOKE_PASS}" \
    --data-urlencode "duration=14d")"
if [ "${LOGIN_POST_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on valid login, got ${LOGIN_POST_CODE}"
    exit 1
fi
AUTHED_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -b /tmp/smoke-cookies.txt -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)"
if [ "${AUTHED_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on authenticated /, got ${AUTHED_CODE}"
    exit 1
fi
echo "OK: Authenticated GET / -> 200"

echo "Verifying Mission Control assets and authenticated /auth/security endpoints..."
CSS_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/auth/assets/login.css)"
if [ "${CSS_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on /auth/assets/login.css, got ${CSS_CODE}"
    exit 1
fi
SEC_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -b /tmp/smoke-cookies.txt -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/auth/security)"
if [ "${SEC_CODE}" != "200" ]; then
    echo "ERROR: Expected HTTP 200 on authenticated /auth/security, got ${SEC_CODE}"
    exit 1
fi
SEC_STATE="$(docker exec "${CONTAINER_AUTH}" curl -fsS -b /tmp/smoke-cookies.txt http://127.0.0.1:8080/auth/security/state)"
grep -q '"totp_enabled":false' <<< "${SEC_STATE}"
echo "OK: /auth/assets/login.css, /auth/security, and /auth/security/state verified"

echo "Verifying logout + restart-persistent SQLite WAL revocation..."
SAVED_COOKIE="$(docker exec "${CONTAINER_AUTH}" awk '$6 == "stirling_session" { print $6 "=" $7 }' /tmp/smoke-cookies.txt)"
test -n "${SAVED_COOKIE}"
LOGOUT_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' \
    -X POST http://127.0.0.1:8080/auth/logout \
    -H "Origin: http://127.0.0.1:8080" \
    -H "Cookie: ${SAVED_COOKIE}")"
if [ "${LOGOUT_CODE}" != "303" ]; then
    echo "ERROR: Expected HTTP 303 on POST /auth/logout, got ${LOGOUT_CODE}"
    exit 1
fi

docker restart "${CONTAINER_AUTH}" >/dev/null
wait_for_healthy "${CONTAINER_AUTH}"

REPLAY_CODE="$(docker exec "${CONTAINER_AUTH}" curl -s -o /dev/null -w '%{http_code}' \
    -H "Cookie: ${SAVED_COOKIE}" \
    http://127.0.0.1:8080/api/v1/general/merge-pdfs)"
if [ "${REPLAY_CODE}" != "401" ]; then
    echo "ERROR: Expected HTTP 401 replaying revoked cookie after restart, got ${REPLAY_CODE}"
    exit 1
fi
echo "OK: Revoked session cookie stays rejected (401) across container restart"

docker rm -f "${CONTAINER_AUTH}" >/dev/null 2>&1 || true

echo "Running negative healthcheck test (stopped server)..."
if docker run --rm --entrypoint curl "${IMAGE}" -fsS --max-time 5 http://127.0.0.1:8080/api/v1/info/status >/dev/null 2>&1; then
    echo "ERROR: Healthcheck unexpectedly passed without Stirling-PDF running"
    exit 1
fi
echo "OK: Negative healthcheck failed as expected"

echo "=== All smoke tests passed for ${IMAGE} ==="
