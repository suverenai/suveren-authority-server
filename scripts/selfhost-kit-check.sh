#!/usr/bin/env bash
# Install-kit check: build the image, run deploy/compose/install.sh as the CURRENT (non-root) user, first with typed
# answers (a run that stops after the questions, then one that only presses Enter), then again with --yes, with
# your own certificate files (TLS mode 2, a throwaway CA, two .test names reached with curl --resolve), push off,
# then look at what really runs. Same script in CI (job selfhost-kit) and locally.
#
#   scripts/selfhost-kit-check.sh [project-prefix]       default prefix: selfhost-kit-<random>
#
# Needs Docker with the compose plugin, node, openssl, curl. Everything it creates is named after the prefix
# (compose project, volumes, networks, the image) or lives in one temporary folder, and is removed at the end,
# also on failure. It does not prune anything else.
#
# Environment (all optional):
#   KIT_PORT          the one published HTTPS port on 127.0.0.1 (default 18443; must be 18000 or higher)
#   AS_IMAGE          use this already built image instead of building one
#   KIT_SHELL         the shell that runs install.sh (default sh; on Debian/Ubuntu that is dash)
set -euo pipefail

cd "$(dirname "$0")/.."
REPO=$(pwd)
P="${1:-selfhost-kit-$(openssl rand -hex 3)}"
case "$P" in selfhost-kit-*) ;; *) echo "the prefix must start with selfhost-kit-" >&2; exit 2;; esac
PORT="${KIT_PORT:-18443}"
[ "$PORT" -ge 18000 ] || { echo "KIT_PORT must be 18000 or higher" >&2; exit 2; }
SH="${KIT_SHELL:-sh}"
# The phone app is built from the gateway commit pinned in the Dockerfile (GATEWAY_SHA); no override here.
GW_SHA="$(sed -n 's/^ARG GATEWAY_SHA=//p' Dockerfile | head -1)"
BUILT_IMAGE=0
if [ -z "${AS_IMAGE:-}" ]; then AS_IMAGE="$P-as:check"; BUILT_IMAGE=1; fi
WORK="$(mktemp -d)"
KIT="$WORK/kit"
ASH=as.kit.test
APPH=approve.kit.test
ISSUER="Smith & Co #1 \$x 'q'"
EMAIL=admin@kit.test

# Nothing from the shell's own proxy settings may leak into the kit (Compose reads the shell first).
unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy ALL_PROXY all_proxy NODE_EXTRA_CA_CERTS

step() { echo; echo "=== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
dc() { (cd "$KIT" && docker compose "$@"); }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- FAILED (exit $status). Authority Server log (last 60 lines):"
    dc logs --tail 60 as 2>&1 || true
  fi
  if [ -d "$KIT" ]; then dc down -v --remove-orphans >/dev/null 2>&1 || true; fi
  docker volume rm "${P}_pgdata" >/dev/null 2>&1 || true
  if [ "$BUILT_IMAGE" = 1 ]; then docker rmi "$AS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK" "${HOMEDIR:-}"
  exit "$status"
}
trap cleanup EXIT

step "who runs this: uid $(id -u) ($([ "$(id -u)" = 0 ] && echo root || echo non-root)), install shell: $SH"
if curl -s -o /dev/null --max-time 2 "https://127.0.0.1:$PORT" 2>/dev/null || (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then
  fail "port $PORT is already in use; set KIT_PORT"
fi

if [ "$BUILT_IMAGE" = 1 ]; then
  step "build the image (phone app from gateway commit $GW_SHA)"
  docker build -t "$AS_IMAGE" .
fi

step "throwaway CA and one certificate for $ASH and $APPH"
(
  cd "$WORK"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=kit check CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=$ASH" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s,DNS:%s\nbasicConstraints=CA:FALSE\n' "$ASH" "$APPH" > ext.cnf
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile ext.cnf >/dev/null 2>&1
)

step "copy the kit (without local state)"
mkdir -p "$KIT"
tar -C deploy/compose --exclude=./.env --exclude=./secrets --exclude=./certs --exclude=./backups --exclude=./caddy/tls.caddy -cf - . | tar -C "$KIT" -xf -

# The first install is typed, as a person does it (answers on stdin, no terminal). The certificate is given as a
# path under ~ (a folder in the home directory, removed at the end).
HOMEDIR="$(mktemp -d "$HOME/selfhost-kit-check.XXXXXX")"
cp "$WORK/server.crt" "$WORK/server.key" "$HOMEDIR/"
HD="~/${HOMEDIR##*/}"

step "a typed install that stops after the questions: a wrong ~/ path is named and asked again, the answers are kept"
# An empty volume with the database's name stands in for an existing database: install.sh must stop at that check.
docker volume create "${P}_pgdata" >/dev/null
# AS_IMAGE, the two names, company, email, port, database (Enter = bundled), email (Enter = none), push off,
# certificates (Enter = 2), a certificate path that does not exist, then the right one, then the key.
printf '%s\n' "$AS_IMAGE" "$ASH" "$APPH" "$ISSUER" "$EMAIL" "$PORT" "" "" off "" "$HD/nope.crt" "$HD/server.crt" "$HD/server.key" > "$WORK/answers1"
if (cd "$KIT" && env -u AS_IMAGE COMPOSE_PROJECT_NAME="$P" BIND_ADDR=127.0.0.1 BACKUP_HOUR=08 "$SH" ./install.sh < "$WORK/answers1") > "$WORK/install0.out" 2>&1; then
  cat "$WORK/install0.out"; fail "install.sh went on although a database volume of this project exists without ./secrets"
fi
cat "$WORK/install0.out"
grep -qF "the file $HOMEDIR/nope.crt was not found. Please try again." "$WORK/install0.out" || fail "the missing certificate file is not named with ~ expanded, or not asked again"
grep -q 'already exists' "$WORK/install0.out" || fail "install.sh did not stop at the existing-database check"
[ "$(sed -n 's/^AS_HOST=//p' "$KIT/.env")" = "\"$ASH\"" ] || fail ".env does not hold the answers of the stopped run"
[ "$(mode_of "$KIT/.env")" = 600 ] || fail ".env is mode $(mode_of "$KIT/.env"), expected 600"
cmp -s "$WORK/server.crt" "$KIT/certs/server.crt" || fail "the certificate given as $HD/server.crt was not copied"
[ ! -e "$KIT/secrets/signing_key" ] || fail "a signing key was generated"
docker volume rm "${P}_pgdata" >/dev/null
ok "named $HOMEDIR/nope.crt and asked again; .env (600) holds the answers; no key"

step "the same install again, every question answered with Enter (no terminal: no pull progress)"
for _i in $(seq 1 20); do echo; done > "$WORK/answers2"
(cd "$KIT" && env -u AS_IMAGE "$SH" ./install.sh < "$WORK/answers2") > "$WORK/install.out" 2>&1 || { cat "$WORK/install.out"; fail "install.sh failed"; }
cat "$WORK/install.out"
if grep -q -E 'Pulling fs layer|Downloading|Extracting' "$WORK/install.out"; then fail "install.sh printed pull progress without a terminal"; fi
FP1="$(sed -n 's/^ Key fingerprint (SHA-256): //p' "$WORK/install.out")"
echo "$FP1" | grep -Eq '^([0-9A-F]{4}:){15}[0-9A-F]{4}$' || fail "install.sh did not print the fingerprint in the gateway format (16 groups of 4, colons): '$FP1'"
ok "fingerprint printed in the gateway format"

curl_as() { curl -sS --max-time 15 --cacert "$WORK/ca.pem" --resolve "$ASH:$PORT:127.0.0.1" --resolve "$APPH:$PORT:127.0.0.1" "$@"; }
EXPECTED_MIGRATIONS="$(ls apps/as/migrations | grep -c '\.sql$')"

step "health over HTTPS: migrations applied == expected"
HEALTH="$(curl_as "https://$ASH:$PORT/api/health")"
echo "$HEALTH" | node -e "
const h=JSON.parse(require('fs').readFileSync(0,'utf8'));const m=h.migrations;
if(h.status!=='ok'||!m||m.applied!==m.expected||m.expected!==Number(process.argv[1])){console.error('bad health: '+JSON.stringify(h));process.exit(1)}
console.log('ok: status ok, migrations '+m.applied+' of '+m.expected)" "$EXPECTED_MIGRATIONS" || fail "health is not ok"

step "the phone app answers on its own name, with the company's address filled in"
curl_as "https://$APPH:$PORT/" | grep "name=\"suveren-as-url\" content=\"https://$ASH:$PORT\"" >/dev/null || fail "the phone app page does not carry https://$ASH:$PORT in the suveren-as-url tag"
ok "tag filled with https://$ASH:$PORT"
curl_as -D - -o /dev/null "https://$APPH:$PORT/" | grep -i "^content-security-policy: .*connect-src 'self' https://$ASH:$PORT" >/dev/null || fail "the phone app's CSP does not name https://$ASH:$PORT"
[ "$(curl_as -o /dev/null -w '%{http_code}' -X POST "https://$APPH:$PORT/")" = 405 ] || fail "POST to the phone app is not refused with 405"
curl_as --path-as-is "https://$APPH:$PORT/../../package.json" | grep -q '"name"' && fail "path traversal returned a file"
ok "CSP names the company address, POST is 405, no traversal"

step "company name reaches the container byte for byte"
GOT="$(dc exec -T as printenv SUVEREN_ISSUER_NAME)"
[ "$GOT" = "$ISSUER" ] || fail "SUVEREN_ISSUER_NAME in the container is '$GOT', expected '$ISSUER'"
ok "'$GOT'"

step "the kit's compose.yaml sets API-key retirement on and signed team changes off by default, and API_KEY_RETIRE reaches the container"
[ "$(dc exec -T as printenv SUVEREN_API_KEY_RETIRE)" = on ] || fail "SUVEREN_API_KEY_RETIRE is not 'on' in the running server by default"
[ "$(dc exec -T as printenv SUVEREN_TEAM_CONFIG_SIGNED)" = off ] || fail "SUVEREN_TEAM_CONFIG_SIGNED is not 'off' in the running server by default"
[ "$(API_KEY_RETIRE=off dc config | sed -n 's/^ *SUVEREN_API_KEY_RETIRE: //p' | tr -d "'\"")" = off ] || fail "API_KEY_RETIRE=off does not reach the server's settings"
ok "retire on, team signing off; API_KEY_RETIRE=off is passed through"

step "one administrator, key file mode 0400, .env mode 600"
USERS="$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select count(*) from users' | tr -d '[:space:]')"
[ "$USERS" = 1 ] || fail "expected 1 account, found $USERS"
IDS="$(dc exec -T as printenv ADMIN_USER_IDS | tr -d '[:space:]')"
[ -n "$IDS" ] && [ "${IDS#*,}" = "$IDS" ] || fail "expected exactly one id in ADMIN_USER_IDS, got '$IDS'"
[ "$(dc exec -T db psql -U suveren -d suveren_as -tAc "select id from users" | tr -d '[:space:]')" = "$IDS" ] || fail "ADMIN_USER_IDS is not the account's id"
[ "$(mode_of "$KIT/secrets/admin_api_key")" = 400 ] || fail "admin_api_key is mode $(mode_of "$KIT/secrets/admin_api_key"), expected 400"
[ "$(mode_of "$KIT/.env")" = 600 ] || fail ".env is mode $(mode_of "$KIT/.env"), expected 600"
[ -s "$KIT/secrets/admin_api_key" ] || fail "admin_api_key is empty"
ok "1 account, 1 id in ADMIN_USER_IDS, admin_api_key 0400, .env 600"

step "the containers can read what the installer wrote (certificate, key, secrets) although the installer is uid $(id -u)"
dc exec -T proxy cat /certs/server.key >/dev/null || fail "the proxy cannot read the private key"
dc exec -T proxy cat /certs/server.crt >/dev/null || fail "the proxy cannot read the certificate"
dc exec -T proxy cat /etc/caddy/tls.caddy >/dev/null || fail "the proxy cannot read caddy/tls.caddy"
dc exec -T as sh -c 'test -r /run/secrets/signing_key && test -r /run/secrets/db_url' || fail "the server cannot read its secrets"
ok "proxy and server read their files"

step "the fingerprint is the one a gateway computes from the public key the server serves"
PUBHEX="$(curl_as "https://$ASH:$PORT/api/as/pubkey" | node -e "process.stdout.write(JSON.parse(require('fs').readFileSync(0,'utf8')).publicKey)")"
GWFP="$(node -e "const d=require('crypto').createHash('sha256').update(Buffer.from(process.argv[1],'hex')).digest('hex').toUpperCase();console.log(d.match(/.{1,4}/g).join(':'))" "$PUBHEX")"
[ "$GWFP" = "$FP1" ] || fail "install.sh printed $FP1, a gateway computes $GWFP"
ok "$FP1"

SIGN_SUM1="$(shasum -a 256 "$KIT/secrets/signing_key" | cut -d' ' -f1)"
KEY_SUM1="$(shasum -a 256 "$KIT/secrets/admin_api_key" | cut -d' ' -f1)"
cp "$KIT/.env" "$WORK/env.before"

step "install.sh again, answers only from .env: same key, still one administrator, .env byte for byte the same"
(cd "$KIT" && env -u ISSUER_NAME -u ADMIN_EMAIL -u AS_HOST -u APP_HOST -u HTTPS_PORT -u BIND_ADDR -u DB_MODE -u EMAIL_TRANSPORT -u PUSH -u TLS_MODE -u TLS_CERT_FILE -u TLS_KEY_FILE -u COMPOSE_PROJECT_NAME -u BACKUP_HOUR AS_IMAGE="$AS_IMAGE" "$SH" ./install.sh --yes) > "$WORK/install2.out" 2>&1 || { cat "$WORK/install2.out"; fail "the second install.sh failed"; }
FP2="$(sed -n 's/^ Key fingerprint (SHA-256): //p' "$WORK/install2.out")"
[ "$FP2" = "$FP1" ] || fail "the fingerprint changed on the second run: $FP1 -> $FP2"
[ "$(shasum -a 256 "$KIT/secrets/signing_key" | cut -d' ' -f1)" = "$SIGN_SUM1" ] || fail "signing key file changed"
[ "$(shasum -a 256 "$KIT/secrets/admin_api_key" | cut -d' ' -f1)" = "$KEY_SUM1" ] || fail "admin key file changed"
[ "$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select count(*) from users' | tr -d '[:space:]')" = 1 ] || fail "a second account appeared"
cmp "$WORK/env.before" "$KIT/.env" || fail ".env changed on a re-run with the same answers"
[ "$(dc exec -T as printenv SUVEREN_ISSUER_NAME)" = "$ISSUER" ] || fail "the company name changed after the re-run"
grep -q 'administrator: already created' "$WORK/install2.out" || fail "the second run did not say the administrator exists"
ok "same fingerprint, same files, 1 account, same .env"

step "install.sh without ./secrets next to an existing database: refuses and changes nothing"
mv "$KIT/secrets" "$WORK/secrets.away"
if (cd "$KIT" && "$SH" ./install.sh --yes) > "$WORK/install3.out" 2>&1; then cat "$WORK/install3.out"; fail "install.sh went on without ./secrets"; fi
grep -q 'already exists' "$WORK/install3.out" || { cat "$WORK/install3.out"; fail "the refusal does not say that the database exists"; }
[ ! -e "$KIT/secrets/signing_key" ] || fail "a signing key was generated"
rm -rf "$KIT/secrets"; mv "$WORK/secrets.away" "$KIT/secrets"
ok "refused: $(grep -m1 -o 'the database of this server already exists[^.]*' "$WORK/install3.out")"

step "a company name with a line break is refused"
if (cd "$KIT" && ISSUER_NAME="$(printf 'a\nb')" "$SH" ./install.sh --yes) > "$WORK/install4.out" 2>&1; then fail "a line break in the company name was accepted"; fi
grep -q 'control character' "$WORK/install4.out" || { cat "$WORK/install4.out"; fail "the refusal does not name the control character"; }
cmp "$WORK/env.before" "$KIT/.env" || fail ".env changed after a refused run"
ok "refused, .env untouched"

step "backup now, then restore into a scratch database"
dc logs backup 2>&1 | grep -q 'every night at 08:30 UTC' || fail "the backup service did not start with BACKUP_HOUR=08 (octal trap)"
dc exec -T backup /bin/bash /backup.sh now || fail "backup now failed"
DUMP="$(ls -t "$KIT"/backups/suveren-*.dump | head -1)"
[ -r "$DUMP" ] || fail "the dump $DUMP cannot be read by the person who installed"
dc exec -T db createdb -U suveren restore_check
dc cp "$DUMP" db:/tmp/r.dump
dc exec -T db pg_restore -U suveren -d restore_check --no-owner /tmp/r.dump
RESTORED="$(dc exec -T db psql -U suveren -d restore_check -tAc 'select count(*) from schema_migrations' | tr -d '[:space:]')"
[ "$RESTORED" = "$EXPECTED_MIGRATIONS" ] || fail "the restored database has $RESTORED migrations, expected $EXPECTED_MIGRATIONS"
[ "$(dc exec -T db psql -U suveren -d restore_check -tAc 'select count(*) from users' | tr -d '[:space:]')" = 1 ] || fail "the restored database does not hold the administrator"
dc exec -T db dropdb -U suveren restore_check
ok "dump readable by uid $(id -u), restored: $RESTORED migrations, 1 account"

step "a stale .part file is removed by the next backup (and a fresh one is left alone)"
dc exec -T backup sh -c 'touch -d "3 hours ago" /backups/.suveren-old.dump.part; touch /backups/.suveren-new.dump.part'
dc exec -T backup /bin/bash /backup.sh now >/dev/null
dc exec -T backup test ! -e /backups/.suveren-old.dump.part || fail "the stale partial dump is still there"
dc exec -T backup test -e /backups/.suveren-new.dump.part || fail "a fresh partial dump was deleted"
dc exec -T backup rm -f /backups/.suveren-new.dump.part
ok "stale removed, fresh kept"

step "no secret in the logs, in docker inspect, in .env or in what install.sh printed"
{ dc logs 2>&1; docker inspect $(dc ps -aq) 2>&1; cat "$KIT/.env" "$WORK/install0.out" "$WORK/install.out" "$WORK/install2.out"; } > "$WORK/everything.txt"
for f in signing_key db_password admin_api_key db_url; do
  secret="$(tr -d '\n' < "$KIT/secrets/$f")"
  [ -n "$secret" ] || fail "secrets/$f is empty"
  if grep -qF -- "$secret" "$WORK/everything.txt"; then fail "the content of secrets/$f appears in logs, inspect, .env or the installer output"; fi
done
ok "none of signing_key, db_password, admin_api_key, db_url appears"

step "ALL KIT CHECKS PASSED (teardown follows)"
