#!/usr/bin/env bash
# End-to-end tests against the running Docker Compose stack.
#
#   docker compose up -d --build
#   bash tests/e2e/run.sh
#
# Covers: health of all services, CORS, registration/login/session, research
# inference on known flows, CSV batch analysis with metrics, record listing,
# details and deletion, user isolation, and the frontend pages.
# Exits non-zero on the first failed assertion (this gates deployment in CI).
set -euo pipefail

API="${API_URL:-http://localhost:8080}"
WEB="${WEB_URL:-http://localhost}"
ORIGIN="${E2E_ORIGIN:-http://localhost}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CSV="$ROOT/dataset/sample_flows.csv"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
pass() { PASS=$((PASS + 1)); echo "  ✔ $1"; }
fail() { echo "  ✘ $1"; [ -n "${2:-}" ] && echo "    got: $2"; exit 1; }
# check "<description>" "<jq expression that must be true>" "<json>"
check() { echo "$3" | jq -e "$2" >/dev/null 2>&1 && pass "$1" || fail "$1" "$(echo "$3" | head -c 400)"; }

# call METHOD PATH [TOKEN] [JSON] -> sets $STATUS and $BODY
call() {
  local method=$1 path=$2 token=${3:-} data=${4:-}
  local args=(-s -o "$TMP/body" -w '%{http_code}' -X "$method" "$API$path" -H "Origin: $ORIGIN")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data "$data")
  STATUS=$(curl "${args[@]}")
  BODY=$(cat "$TMP/body")
}
expect_status() { [ "$STATUS" = "$1" ] && pass "$2 (HTTP $1)" || fail "$2: expected HTTP $1, got $STATUS" "$BODY"; }

echo "▶ Waiting for the stack at $API"
for i in $(seq 1 60); do
  if curl -fs "$API/api/health" >/dev/null 2>&1; then break; fi
  [ "$i" = 60 ] && fail "stack did not become healthy"
  sleep 3
done

echo "▶ Health & CORS"
call GET /api/health
expect_status 200 "PHP API is healthy"
check "PHP reports the ML service as reachable" '.ml_service == "ok"' "$BODY"
HEADERS=$(curl -s -D - -o /dev/null -X OPTIONS "$API/api/detections" \
  -H "Origin: $ORIGIN" -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: authorization,content-type')
echo "$HEADERS" | grep -qi '^access-control-allow-origin:' && pass "CORS preflight allows the frontend origin" || fail "CORS preflight" "$HEADERS"
echo "$HEADERS" | grep -qi '^access-control-allow-headers:.*authorization' && pass "CORS allows the Authorization header" || fail "CORS headers" "$HEADERS"

echo "▶ Frontend"
WEB_STATUS=$(curl -s -o "$TMP/web" -w '%{http_code}' "$WEB/")
[ "$WEB_STATUS" = 200 ] && grep -q "Sentinel IDS" "$TMP/web" && pass "dashboard page is served" || fail "dashboard page" "$WEB_STATUS"
WEB_STATUS=$(curl -s -o /dev/null -w '%{http_code}' "$WEB/login/")
[ "$WEB_STATUS" = 200 ] && pass "login page is served" || fail "login page" "$WEB_STATUS"

echo "▶ Registration & login"
EMAIL="e2e-$(date +%s)-$RANDOM@example.com"
call POST /api/auth/register "" "{\"name\":\"E2E Analyst\",\"email\":\"$EMAIL\",\"password\":\"e2e-secret-123\"}"
expect_status 201 "register a new user"
call POST /api/auth/register "" "{\"name\":\"E2E Analyst\",\"email\":\"$EMAIL\",\"password\":\"e2e-secret-123\"}"
expect_status 409 "duplicate registration is rejected"
call POST /api/auth/login "" "{\"email\":\"$EMAIL\",\"password\":\"wrong-password\"}"
expect_status 401 "wrong password is rejected"
call POST /api/auth/login "" "{\"email\":\"$EMAIL\",\"password\":\"e2e-secret-123\"}"
expect_status 200 "login"
TOKEN=$(echo "$BODY" | jq -r .token)
call GET /api/auth/me "$TOKEN"
expect_status 200 "session token identifies the user"
check "me returns the registered email" ".user.email == \"$EMAIL\"" "$BODY"
call GET /api/detections
expect_status 401 "records require sign-in"

echo "▶ Research inference (real model via PHP → Flask)"
call GET /api/features
check "model exposes 77 features" '.features | length == 77' "$BODY"
call GET /api/model
check "model info is the Random Forest" '.type == "RandomForestClassifier"' "$BODY"
call GET /api/samples
SAMPLES="$BODY"
for key in $(echo "$SAMPLES" | jq -r 'keys[]'); do
  expected=$(echo "$SAMPLES" | jq -r ".\"$key\".expected")
  payload=$(echo "$SAMPLES" | jq -c "{features: .\"$key\".features, label: .\"$key\".name}")
  call POST /api/detections "$TOKEN" "$payload"
  [ "$STATUS" = 201 ] || fail "analyse $key" "$BODY"
  check "sample '$key' is classified as $expected" ".prediction == \"$expected\"" "$BODY"
done
call POST /api/detections "$TOKEN" '{"features":{"Flow Duration":"abc"}}'
expect_status 422 "non-numeric feature is rejected"

echo "▶ CSV batch analysis"
STATUS=$(curl -s -o "$TMP/body" -w '%{http_code}' -X POST "$API/api/detections/batch" \
  -H "Authorization: Bearer $TOKEN" -F "file=@$CSV;type=text/csv")
BODY=$(cat "$TMP/body")
expect_status 201 "upload dataset/sample_flows.csv"
check "49 rows, 1 invalid (inf) row" '.details.summary.rows == 49 and .details.summary.invalid_rows == 1' "$BODY"
check "metrics computed against the Label column" '.details.summary.metrics.accuracy >= 0.9' "$BODY"
check "24 attacks found" '.attacks == 24' "$BODY"
BATCH_ID=$(echo "$BODY" | jq -r .id)

echo "▶ Records (listing, details, filter, delete)"
call GET "/api/detections?per_page=50" "$TOKEN"
check "all analyses are stored as records" '.total == 6' "$BODY"
call GET "/api/detections?prediction=ATTACK&per_page=50" "$TOKEN"
check "filter by prediction works" '[.items[].prediction] | all(. == "ATTACK")' "$BODY"
call GET "/api/detections/$BATCH_ID" "$TOKEN"
check "batch record details include per-flow results" '.details.results | length == 49' "$BODY"
call GET /api/stats "$TOKEN"
check "stats total the analysed flows" '.flows == 53' "$BODY"

call POST /api/auth/register "" "{\"name\":\"Other User\",\"email\":\"other-$EMAIL\",\"password\":\"e2e-secret-123\"}"
OTHER=$(echo "$BODY" | jq -r .token)
call GET "/api/detections/$BATCH_ID" "$OTHER"
expect_status 404 "another user cannot read the record"

call DELETE "/api/detections/$BATCH_ID" "$TOKEN"
expect_status 200 "delete a record"
call GET "/api/detections/$BATCH_ID" "$TOKEN"
expect_status 404 "deleted record is gone"

call POST /api/auth/logout "$TOKEN"
expect_status 200 "logout"
call GET /api/auth/me "$TOKEN"
expect_status 401 "token is revoked after logout"

echo
echo "All $PASS end-to-end checks passed."
