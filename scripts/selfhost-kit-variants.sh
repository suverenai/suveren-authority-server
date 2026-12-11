#!/usr/bin/env bash
# Install-kit variants: the install choices scripts/selfhost-kit-check.sh does not run, each against REAL servers
# (no mocks). One variant per run; CI runs each as its own job (selfhost-kit-variant).
#
#   scripts/selfhost-kit-variants.sh <variant>
#
#   external-db     your own Postgres 16 over TLS with a company CA (a separate container stands in for the company's
#                   database): install.sh refuses without the CA and with a wrong CA, works with the right one; the
#                   server's connection really is TLS; a wrong CA later makes the server refuse to start.
#   smtp            email through SMTP (a real mail server, Mailpit), push off: an administrator's login email is
#                   delivered with the configured sender and a link to this server, never to suveren.ai.
#   push            push on: install.sh makes the VAPID key, the server serves its public half, `suveren-as
#                   push-check` reaches the push services through a real forward proxy (Squid), and fails visibly
#                   once that proxy is stopped. (No phone: a real notification delivery is not part of this.)
#   backup-restore  backup.sh, then the database volume is deleted and the dump restored as the README says:
#                   healthy, same administrator, its API key still works, same signing key fingerprint.
#   rerun           install.sh again over a running install (push on): nothing changes, nothing restarts, no new
#                   key; then again with a different AS_IMAGE (the update path): only `as` is recreated.
#   acme-dns-config TLS mode 1 (ACME DNS-01) WITHOUT a real domain or DNS account: the files install.sh writes for
#                   mode 1 render with `docker compose config` (the proxy gets the token, nothing else changes), and
#                   the Caddy image built from caddy/Dockerfile.dns-plugin.example accepts the Caddyfile. Nothing
#                   is started and no CA is asked for a certificate.
#
# Needs Docker with the compose plugin, node, openssl, curl. Names start with kitvar-<variant>-<random> (compose
# project, volumes, networks, the extra containers, image tags); ports are 28000-28999 only. Everything it creates
# is removed at the end, also on failure. It prunes nothing.
#
# Environment (all optional):
#   AS_IMAGE          use this already built image instead of building one (kitvar-<variant>-<random>-as:check)
#   KIT_GATEWAY_SHA   the gateway commit the phone app is built from (see selfhost-kit-check.sh). Default e6548af2.
#   KIT_SHELL         the shell that runs install.sh (default sh)
#   KITVAR_COMPANY_HOST / KITVAR_COMPANY_BIND
#                     how containers reach the "company" servers (database, mail) that live OUTSIDE the stack, and
#                     where those publish their ports. Default: macOS host.docker.internal / 127.0.0.1; Linux
#                     <docker0 address, dashes>.sslip.io (public DNS for that address) / the docker0 address.
set -euo pipefail

usage() { sed -n '2,28p' "$0" >&2; }
V="${1:-}"
case "$V" in external-db|smtp|push|backup-restore|rerun|acme-dns-config) ;; *) usage; exit 2;; esac

cd "$(dirname "$0")/.."
P="kitvar-$V-$(openssl rand -hex 3)"
PORT=28443
DBPORT=28432
SMTPPORT=28025
MAILAPIPORT=28080
SH="${KIT_SHELL:-sh}"
GW_SHA="${KIT_GATEWAY_SHA:-e6548af2739115993b26aa72adab9fb412d9a766}"
BUILT_IMAGE=0
if [ -z "${AS_IMAGE:-}" ]; then AS_IMAGE="$P-as:check"; BUILT_IMAGE=1; fi
WORK="$(mktemp -d)"
KIT="$WORK/kit"
ASH=as.kit.test
APPH=approve.kit.test
ISSUER="Kit Variant Co"
EMAIL=admin@kit.test
EXTRA_CONTAINERS=()
EXTRA_NETWORKS=()
EXTRA_TAGS=()
MAILPIT_IMAGE=axllent/mailpit:v1.33.1@sha256:aef2aacc11f075ec0fb6874275ee4a421e688e11a96ebb296134d1735c7761ce
SQUID_IMAGE=ubuntu/squid:6.6-24.04_edge@sha256:d9c34c5ab74c6dd41cf1070d9b4221aac072e67e983527ca2d41512958f77506
# The company's database: the same Postgres 16 the kit bundles.
PG_IMAGE=postgres:16.16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a

unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy ALL_PROXY all_proxy NODE_EXTRA_CA_CERTS

step() { echo; echo "=== [$V] $*"; }
fail() { echo "FAIL [$V]: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sum_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
dc() { (cd "$KIT" && docker compose "$@"); }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ -f "$KIT/.env" ]; then
    echo "--- FAILED (exit $status). Authority Server log (last 60 lines):"
    dc logs --tail 60 as 2>&1 || true
  fi
  if [ -f "$KIT/.env" ]; then dc down -v --remove-orphans >/dev/null 2>&1 || true; fi
  for c in ${EXTRA_CONTAINERS[@]+"${EXTRA_CONTAINERS[@]}"}; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  for n in ${EXTRA_NETWORKS[@]+"${EXTRA_NETWORKS[@]}"}; do docker network rm "$n" >/dev/null 2>&1 || true; done
  # what a failed install.sh may have left before it wrote .env
  for c in $(docker ps -aq --filter "label=com.docker.compose.project=$P"); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  for v in $(docker volume ls -q --filter "label=com.docker.compose.project=$P"); do docker volume rm "$v" >/dev/null 2>&1 || true; done
  for n in $(docker network ls -q --filter "label=com.docker.compose.project=$P"); do docker network rm "$n" >/dev/null 2>&1 || true; done
  for t in ${EXTRA_TAGS[@]+"${EXTRA_TAGS[@]}"}; do docker rmi "$t" >/dev/null 2>&1 || true; done
  if [ "$BUILT_IMAGE" = 1 ]; then docker rmi "$AS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

# The "company" servers (database, mail) are not part of the stack: containers reach them the way they reach any
# host on the company network, through an address of this machine.
if [ "$(uname)" = Darwin ]; then
  CO_HOST="${KITVAR_COMPANY_HOST:-host.docker.internal}"; CO_BIND="${KITVAR_COMPANY_BIND:-127.0.0.1}"
else
  _gw="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
  # A NAME, not the address: node-postgres checks a database certificate for an IP host against "localhost" and
  # refuses it. sslip.io is public DNS that answers <a-b-c-d>.sslip.io with a.b.c.d.
  CO_HOST="${KITVAR_COMPANY_HOST:-$(printf '%s' "$_gw" | tr . -).sslip.io}"; CO_BIND="${KITVAR_COMPANY_BIND:-$_gw}"
fi
# From this script (the host), the company servers are at their bind address.
CO_FROM_HOST="$CO_BIND"; [ "$CO_FROM_HOST" = 0.0.0.0 ] && CO_FROM_HOST=127.0.0.1

port_free() { ! (exec 3<>/dev/tcp/"$1"/"$2") 2>/dev/null; }
step "project $P; uid $(id -u); company servers reached as $CO_HOST (bound to $CO_BIND)"
for p in $PORT $DBPORT $SMTPPORT $MAILAPIPORT; do
  port_free 127.0.0.1 "$p" || fail "port $p is in use on 127.0.0.1"
  port_free "$CO_FROM_HOST" "$p" || fail "port $p is in use on $CO_FROM_HOST"
done

[ "$V" = acme-dns-config ] && [ "$BUILT_IMAGE" = 1 ] && { AS_IMAGE="$P-as:not-built"; BUILT_IMAGE=0; }
if [ "$BUILT_IMAGE" = 1 ]; then
  step "build the image (phone app from gateway commit $GW_SHA)"
  docker build -t "$AS_IMAGE" --build-arg "GATEWAY_REF=$GW_SHA" --build-arg "GATEWAY_SHA=$GW_SHA" .
fi

step "throwaway CA and one certificate for $ASH and $APPH"
(
  cd "$WORK"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=kit variant CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=$ASH" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s,DNS:%s\nbasicConstraints=CA:FALSE\n' "$ASH" "$APPH" > ext.cnf
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile ext.cnf >/dev/null 2>&1
)

mkdir -p "$KIT"
tar -C deploy/compose --exclude=./.env --exclude=./secrets --exclude=./certs --exclude=./backups --exclude=./caddy/tls.caddy -cf - . | tar -C "$KIT" -xf -

# The answers for install.sh --yes; a variant adds or overrides with NAME=value arguments.
kit_install() {
  local out="$1"; shift
  (cd "$KIT" && env AS_IMAGE="$AS_IMAGE" AS_HOST="$ASH" APP_HOST="$APPH" ISSUER_NAME="$ISSUER" ADMIN_EMAIL="$EMAIL" \
    HTTPS_PORT="$PORT" BIND_ADDR=127.0.0.1 DB_MODE=bundled EMAIL_TRANSPORT=none PUSH=off TLS_MODE=2 \
    TLS_CERT_FILE="$WORK/server.crt" TLS_KEY_FILE="$WORK/server.key" COMPOSE_PROJECT_NAME="$P" \
    "$@" "$SH" ./install.sh --yes) > "$out" 2>&1
}
# install.sh again with every answer from .env (only AS_IMAGE may be given).
kit_rerun() {
  local out="$1"; shift
  (cd "$KIT" && env "$@" "$SH" ./install.sh --yes) > "$out" 2>&1
}

curl_as() { curl -sS --max-time 15 --cacert "$WORK/ca.pem" --resolve "$ASH:$PORT:127.0.0.1" --resolve "$APPH:$PORT:127.0.0.1" "$@"; }
EXPECTED_MIGRATIONS="$(ls apps/as/migrations | grep -c '\.sql$')"

check_health() {
  local h
  h="$(curl_as "https://$ASH:$PORT/api/health")" || fail "no answer from https://$ASH:$PORT/api/health"
  printf '%s' "$h" | node -e "
const h=JSON.parse(require('fs').readFileSync(0,'utf8'));const m=h.migrations;
if(h.status!=='ok'||!m||m.applied!==m.expected||m.expected!==Number(process.argv[1])){console.error('bad health: '+JSON.stringify(h));process.exit(1)}
console.log('ok: health status ok, migrations '+m.applied+' of '+m.expected)" "$EXPECTED_MIGRATIONS" || fail "health is not ok"
}
check_schema_status() {
  dc exec -T as suveren-as schema-status | tail -1 | grep -qx "applied=$EXPECTED_MIGRATIONS expected=$EXPECTED_MIGRATIONS" || fail "schema-status is not applied=$EXPECTED_MIGRATIONS expected=$EXPECTED_MIGRATIONS"
  ok "schema-status applied=$EXPECTED_MIGRATIONS expected=$EXPECTED_MIGRATIONS"
}
fingerprint_of() { sed -n 's/^ Key fingerprint (SHA-256): //p' "$1"; }
served_fingerprint() {
  curl_as "https://$ASH:$PORT/api/as/pubkey" | node -e "const k=JSON.parse(require('fs').readFileSync(0,'utf8')).publicKey;const d=require('crypto').createHash('sha256').update(Buffer.from(k,'hex')).digest('hex').toUpperCase();console.log(d.match(/.{1,4}/g).join(':'))"
}
# The admin API key goes into a header file (mode 600), never onto a command line or the screen.
admin_header() {
  ( umask 077; printf 'x-api-key: %s\n' "$(tr -d '\n' < "$KIT/secrets/admin_api_key")" > "$WORK/admin.hdr" )
}
admin_get_invites_status() { curl_as -o /dev/null -w '%{http_code}' -H "@$WORK/admin.hdr" "https://$ASH:$PORT/api/admin/invites"; }
wait_service_healthy() {  # wait_service_healthy <service> <seconds>
  local i=0 cid st
  while [ "$i" -lt "$2" ]; do
    cid="$(dc ps -q "$1" 2>/dev/null || true)"
    st=; [ -n "$cid" ] && st="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || true)"
    [ "$st" = healthy ] && return 0
    sleep 2; i=$((i + 2))
  done
  return 1
}
# id, start time and restart count of every container in the stack: what "keeps running" means.
container_state() {
  docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{.Id}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Status}}' $(dc ps -q) | sort
}
secret_sums() { (cd "$KIT/secrets" && for f in $(ls -A | sort); do [ -f "$f" ] && echo "$f $(sum_of "$f")"; done); }
# No secret in the logs, docker inspect, .env or what install.sh printed.
check_no_secret_leaks() {
  local f secret
  { dc logs 2>&1; docker inspect $(dc ps -aq) 2>&1; cat "$KIT/.env" "$WORK"/install*.out; } > "$WORK/everything.txt"
  for f in "$@"; do
    secret="$(tr -d '\n' < "$KIT/secrets/$f")"
    [ -n "$secret" ] || fail "secrets/$f is empty"
    if grep -qF -- "$secret" "$WORK/everything.txt"; then fail "the content of secrets/$f appears in logs, inspect, .env or the installer output"; fi
  done
  ok "none of $* appears in logs, docker inspect, .env or the installer output"
}
# Writes a file in place (same inode): the running container has it mounted as a single file.
write_in_place() { chmod 600 "$2"; cat "$1" > "$2"; chmod 444 "$2"; }

# ======================================================================================================================
variant_external_db() {
  local PGPW DBURL users ssl_rows plain_rows i
  step "company CA, a wrong CA, and the database certificate for $CO_HOST"
  (
    cd "$WORK"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout dbca.key -out dbca.pem -days 2 -subj "/CN=company database CA" >/dev/null 2>&1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout wrongca.key -out wrongca.pem -days 2 -subj "/CN=company database CA" >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout db.key -out db.csr -subj "/CN=$CO_HOST" >/dev/null 2>&1
    case "$CO_HOST" in *[!0-9.]*) san="DNS:$CO_HOST";; *) san="IP:$CO_HOST";; esac
    printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\n' "$san" > dbext.cnf
    openssl x509 -req -in db.csr -CA dbca.pem -CAkey dbca.key -CAcreateserial -out db.crt -days 2 -extfile dbext.cnf >/dev/null 2>&1
    mkdir pgtls && cp db.crt db.key pgtls/
    printf 'local all all trust\nhostssl all all all scram-sha-256\n' > pgtls/hba.conf
  )
  ok "the wrong CA has the same name as the right one: only its key differs"

  step "the company's Postgres 16 ($P-pg on $CO_BIND:$DBPORT): TLS only (hostssl), password auth"
  PGPW="$(openssl rand -hex 16)"
  EXTRA_CONTAINERS+=("$P-pg")
  docker run -d --name "$P-pg" -p "$CO_BIND:$DBPORT:5432" -v "$WORK/pgtls:/tls:ro" \
    -e POSTGRES_USER=company_as -e POSTGRES_DB=suveren_company -e POSTGRES_PASSWORD="$PGPW" \
    --entrypoint bash "$PG_IMAGE" -c '
      install -o postgres -g postgres -m 600 /tls/db.key /var/lib/postgresql/db.key
      install -o postgres -g postgres -m 644 /tls/db.crt /var/lib/postgresql/db.crt
      install -o postgres -g postgres -m 644 /tls/hba.conf /var/lib/postgresql/hba.conf
      exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/db.crt -c ssl_key_file=/var/lib/postgresql/db.key -c hba_file=/var/lib/postgresql/hba.conf' >/dev/null
  for i in $(seq 1 60); do
    docker exec "$P-pg" pg_isready -h 127.0.0.1 -U company_as -d suveren_company >/dev/null 2>&1 && break
    sleep 1
  done
  docker exec "$P-pg" pg_isready -h 127.0.0.1 -U company_as -d suveren_company >/dev/null || fail "the company database did not start"
  if docker exec -e PGPASSWORD="$PGPW" "$P-pg" psql "host=127.0.0.1 user=company_as dbname=suveren_company sslmode=disable" -tAc 'select 1' >/dev/null 2>&1; then
    fail "the company database accepts a connection without TLS"
  fi
  ok "running; a connection without TLS is refused"
  DBURL="postgres://company_as:$PGPW@$CO_HOST:$DBPORT/suveren_company"

  step "install.sh with the company database and NO company CA: refuses (nothing started, no key)"
  if kit_install "$WORK/install-noca.out" DB_MODE=external EXTERNAL_DB_URL="$DBURL"; then
    cat "$WORK/install-noca.out"; fail "install.sh went on without the company CA"
  fi
  grep -q 'could not read your database' "$WORK/install-noca.out" || { cat "$WORK/install-noca.out"; fail "the refusal is not the database check"; }
  [ ! -e "$KIT/secrets/signing_key" ] || fail "a signing key was generated"
  [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$P")" ] || fail "containers were started"
  ok "refused: $(grep -v '^ERROR' "$WORK/install-noca.out" | grep -i -m1 -E 'certificate|ssl|encryption|pg_hba' || echo '(reason above)')"

  step "install.sh with a WRONG company CA: refuses (nothing started, no key)"
  if kit_install "$WORK/install-wrongca.out" DB_MODE=external EXTERNAL_DB_URL="$DBURL" DB_CA_FILE="$WORK/wrongca.pem"; then
    cat "$WORK/install-wrongca.out"; fail "install.sh accepted a wrong CA"
  fi
  grep -qi -E 'certificate|self.signed' "$WORK/install-wrongca.out" || { cat "$WORK/install-wrongca.out"; fail "the refusal does not name the certificate"; }
  [ ! -e "$KIT/secrets/signing_key" ] || fail "a signing key was generated"
  [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$P")" ] || fail "containers were started"
  ok "refused: $(grep -i -m1 -E 'certificate|self.signed' "$WORK/install-wrongca.out")"

  step "install.sh with the right company CA"
  kit_install "$WORK/install.out" DB_MODE=external EXTERNAL_DB_URL="$DBURL" DB_CA_FILE="$WORK/dbca.pem" || { cat "$WORK/install.out"; fail "install.sh failed with the right CA"; }
  cat "$WORK/install.out"
  check_health
  check_schema_status
  [ -z "$(dc ps -q db 2>/dev/null)" ] || fail "a bundled database runs although the company's is used"
  grep -q '^DB_TLS="verify"$' "$KIT/.env" || fail ".env does not say DB_TLS=verify"
  [ "$(dc exec -T as printenv SUVEREN_DB_CA_FILE)" = /run/secrets/db_ca ] || fail "the server does not get SUVEREN_DB_CA_FILE"
  [ "$(mode_of "$KIT/secrets/db_ca.pem")" = 444 ] || fail "secrets/db_ca.pem is mode $(mode_of "$KIT/secrets/db_ca.pem")"
  ok "no bundled db; DB_TLS=verify; the server reads the company CA"
  users="$(docker exec "$P-pg" psql -U company_as -d suveren_company -tAc 'select count(*) from users' | tr -d '[:space:]')"
  [ "$users" = 1 ] || fail "the company database holds $users accounts, expected 1"
  [ "$(docker exec "$P-pg" psql -U company_as -d suveren_company -tAc 'select id from users' | tr -d '[:space:]')" = "$(dc exec -T as printenv ADMIN_USER_IDS | tr -d '[:space:]')" ] || fail "ADMIN_USER_IDS is not the account in the company database"
  ok "the administrator is in the company database"
  # the server's own connections, seen from the database: all over TLS
  curl_as -o /dev/null "https://$ASH:$PORT/api/health"
  ssl_rows="$(docker exec "$P-pg" psql -U company_as -d suveren_company -tAc "select count(*) from pg_stat_ssl s join pg_stat_activity a using (pid) where a.usename='company_as' and a.client_addr is not null and s.ssl" | tr -d '[:space:]')"
  plain_rows="$(docker exec "$P-pg" psql -U company_as -d suveren_company -tAc "select count(*) from pg_stat_ssl s join pg_stat_activity a using (pid) where a.usename='company_as' and a.client_addr is not null and not s.ssl" | tr -d '[:space:]')"
  [ "$ssl_rows" -ge 1 ] && [ "$plain_rows" = 0 ] || fail "server connections: $ssl_rows over TLS, $plain_rows without"
  ok "the server's connections to the company database: $ssl_rows over TLS, 0 without"

  step "the running server with a wrong CA in secrets/db_ca.pem: refuses to start; the right one back: healthy"
  write_in_place "$WORK/wrongca.pem" "$KIT/secrets/db_ca.pem"
  dc restart as >/dev/null 2>&1 || true
  # Read the log into a variable first: under pipefail, grep stopping at the first match
  # can make the log command die of SIGPIPE and fail the pipe although the line was found.
  aslog=""
  for i in $(seq 1 45); do
    aslog="$(dc logs --since 2m as 2>&1 || true)"
    grep -qi -E 'certificate|self.signed' <<<"$aslog" && break
    sleep 2
  done
  grep -i -m1 -E 'certificate|self.signed' <<<"$aslog" || fail "no certificate error in the log with a wrong CA"
  if wait_service_healthy as 10; then fail "the server is healthy with a wrong CA"; fi
  ok "refused with a wrong CA"
  write_in_place "$WORK/dbca.pem" "$KIT/secrets/db_ca.pem"
  dc restart as >/dev/null
  wait_service_healthy as 180 || fail "the server did not come back with the right CA"
  check_health

  step "install.sh again (answers from .env, CA kept): nothing changes"
  cp "$KIT/.env" "$WORK/env.before"; secret_sums > "$WORK/sums.before"
  kit_rerun "$WORK/install2.out" AS_IMAGE="$AS_IMAGE" || { cat "$WORK/install2.out"; fail "the second install.sh failed"; }
  cmp "$WORK/env.before" "$KIT/.env" || fail ".env changed"
  secret_sums | cmp - "$WORK/sums.before" || fail "a secret changed"
  [ "$(fingerprint_of "$WORK/install2.out")" = "$(fingerprint_of "$WORK/install.out")" ] || fail "the fingerprint changed"
  ok "same .env, same secrets, same fingerprint"

  check_no_secret_leaks signing_key admin_api_key db_url
}

# ======================================================================================================================
variant_smtp() {
  local SMTPURL resp n
  step "the company's mail server: Mailpit ($P-mail, SMTP $CO_BIND:$SMTPPORT, API $CO_BIND:$MAILAPIPORT), login required"
  EXTRA_CONTAINERS+=("$P-mail")
  docker run -d --name "$P-mail" -p "$CO_BIND:$SMTPPORT:1025" -p "$CO_BIND:$MAILAPIPORT:8025" \
    -e MP_SMTP_AUTH_ACCEPT_ANY=1 -e MP_SMTP_AUTH_ALLOW_INSECURE=1 "$MAILPIT_IMAGE" >/dev/null
  for i in $(seq 1 30); do curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/info" >/dev/null 2>&1 && break; sleep 1; done
  curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/info" >/dev/null || fail "Mailpit did not start"
  ok "Mailpit answers"
  SMTPURL="smtp://kitmail:$(openssl rand -hex 12)@$CO_HOST:$SMTPPORT"

  step "install.sh: email smtp, push off, bundled database"
  kit_install "$WORK/install.out" EMAIL_TRANSPORT=smtp SMTP_URL="$SMTPURL" EMAIL_FROM="Kit Variant Approvals <approvals@kit.test>" PUSH=off \
    || { cat "$WORK/install.out"; fail "install.sh failed"; }
  cat "$WORK/install.out"
  check_health
  grep -q 'compose.smtp.yaml' "$KIT/.env" || fail "COMPOSE_FILE does not hold compose.smtp.yaml"
  [ "$(mode_of "$KIT/secrets/smtp_url")" = 444 ] || fail "secrets/smtp_url is mode $(mode_of "$KIT/secrets/smtp_url")"
  dc exec -T as sh -c 'test -r /run/secrets/smtp_url && test -z "${SMTP_URL:-}"' || fail "the server does not read the SMTP URL from its secret file only"
  ok "SMTP URL only as a secret file (mode 444)"

  step "an administrator signs in to the dashboard and sends the login email (POST /api/admin/users/<id>/send-login): it arrives in the mail server"
  curl -sf -X DELETE "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/messages" >/dev/null
  admin_header
  IDS="$(dc exec -T as printenv ADMIN_USER_IDS | tr -d '[:space:]')"
  # send-login needs the administrator's own dashboard sign-in WITH A PASSKEY (apps/as/src/lib/admin-passkey.ts). The first
  # sign-in with the key may only register the passkey; a software passkey (scripts/selfhost-kit-webauthn.mjs) stands in
  # for the person's device here.
  ( umask 077; curl_as -sf -o /dev/null -c "$WORK/admin.jar" -X POST -H "@$WORK/admin.hdr" "https://$ASH:$PORT/api/auth/session" ) || fail "dashboard sign-in with the admin key failed"
  resp="$(curl_as -w '\n%{http_code}' -X POST -b "$WORK/admin.jar" "https://$ASH:$PORT/api/admin/users/$IDS/send-login")" || fail "send-login: no answer"
  [ "$(printf '%s' "$resp" | tail -1)" = 403 ] && printf '%s' "$resp" | grep -q ADMIN_SIGNIN_REQUIRED || fail "send-login with the key-opened session answered $(printf '%s' "$resp" | tail -1), not 403 ADMIN_SIGNIN_REQUIRED"
  ok "send-login with the key-opened session: 403 ADMIN_SIGNIN_REQUIRED"
  curl_as -sf -o "$WORK/pk-options.json" -X POST -b "$WORK/admin.jar" "https://$ASH:$PORT/api/admin/passkey/options" || fail "administrator passkey: no creation options"
  node scripts/selfhost-kit-webauthn.mjs register "$WORK/pk-options.json" "$WORK/pk.key" "https://$ASH:$PORT" > "$WORK/pk-reg.json" || fail "administrator passkey: could not make the registration"
  curl_as -sf -o /dev/null -X POST -b "$WORK/admin.jar" -H 'content-type: application/json' --data-binary "@$WORK/pk-reg.json" "https://$ASH:$PORT/api/admin/passkey/credential" || fail "administrator passkey: registration refused"
  curl_as -sf -o "$WORK/pk-login-options.json" -X POST "https://$ASH:$PORT/api/passkeys/login/options" || fail "passkey sign-in: no challenge"
  node scripts/selfhost-kit-webauthn.mjs assert "$WORK/pk-login-options.json" "$WORK/pk.key" "https://$ASH:$PORT" > "$WORK/pk-login.json" || fail "passkey sign-in: could not sign"
  ( umask 077; curl_as -sf -o /dev/null -c "$WORK/admin.jar" -X POST -H 'content-type: application/json' --data-binary "@$WORK/pk-login.json" "https://$ASH:$PORT/api/passkeys/login" ) || fail "passkey sign-in refused"
  ok "administrator passkey registered from the key-opened session; signed in with it"
  resp="$(curl_as -w '\n%{http_code}' -X POST -b "$WORK/admin.jar" "https://$ASH:$PORT/api/admin/users/$IDS/send-login")" || fail "send-login: no answer"
  [ "$(printf '%s' "$resp" | tail -1)" = 200 ] || { printf '%s\n' "$resp" | sed '$d' | head -c 400; echo; fail "send-login answered HTTP $(printf '%s' "$resp" | tail -1)"; }
  printf '%s' "$resp" | sed '$d' | node -e "const r=JSON.parse(require('fs').readFileSync(0,'utf8'));if(r.delivered!==true||r.loginUrl){console.error(JSON.stringify({delivered:r.delivered,message:r.message}));process.exit(1)}" || fail "send-login did not report delivered by email (or showed the link)"
  ok "send-login: HTTP 200, delivered by email"
  for i in $(seq 1 20); do
    n="$(curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/messages" | node -e "console.log(JSON.parse(require('fs').readFileSync(0,'utf8')).messages_count)")"
    [ "$n" -ge 1 ] && break; sleep 1
  done
  curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/messages" > "$WORK/mail-list.json"
  MID="$(node -e "
const l=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));
if(l.messages_count!==1){console.error('expected 1 message, got '+l.messages_count);process.exit(1)}
const m=l.messages[0];const p=[];
if(m.From.Address!=='approvals@kit.test')p.push('sender address '+m.From.Address);
if(m.From.Name!=='Kit Variant Approvals')p.push('sender name '+m.From.Name);
if(m.To.length!==1||m.To[0].Address!=='$EMAIL')p.push('recipient '+JSON.stringify(m.To));
if(!/Welcome to Suveren/.test(m.Subject))p.push('subject '+m.Subject);
if(p.length){console.error(p.join('; '));process.exit(1)}
console.log(m.ID)" "$WORK/mail-list.json")" || fail "the delivered email is not the expected one"
  ok "one email: from Kit Variant Approvals <approvals@kit.test> to $EMAIL, subject 'Welcome to Suveren ...'"
  # Decoded text and HTML bodies (the raw message is quoted-printable), plus every header.
  { curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/message/$MID" | node -e "const m=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(m.Text);console.log(m.HTML)"
    curl -sf "http://$CO_FROM_HOST:$MAILAPIPORT/api/v1/message/$MID/headers"; } > "$WORK/mail.txt"
  [ "$(grep -c "https://$ASH:$PORT/api/auth/welcome?token=" "$WORK/mail.txt")" -ge 2 ] || fail "the text and HTML bodies do not both link to https://$ASH:$PORT/api/auth/welcome"
  if grep -qi 'suveren\.ai' "$WORK/mail.txt"; then fail "the email (headers or body) names suveren.ai: $(grep -oi '[^ ]*suveren\.ai[^ ]*' "$WORK/mail.txt" | head -3 | sed 's/token=[^&"]*/token=.../g')"; fi
  ok "text and HTML link to https://$ASH:$PORT/api/auth/welcome; no 'suveren.ai' in the bodies or headers"
  rm -f "$WORK/mail.txt" "$WORK/admin.hdr" "$WORK/admin.jar" "$WORK/pk.key" "$WORK"/pk-*.json

  check_no_secret_leaks signing_key db_password admin_api_key db_url smtp_url

  # The administrator has a passkey now (above). The kit's key file is not needed any more; a new key comes from the
  # server's own command, and the old key stops at once (apps/as/src/lib/admin-key.ts).
  step "install.sh again after the passkey: it removes secrets/admin_api_key; rotate-admin-key makes a new key and the old one stops"
  ( umask 077; printf 'x-api-key: %s\n' "$(tr -d '\n' < "$KIT/secrets/admin_api_key")" > "$WORK/old.hdr" )
  kit_rerun "$WORK/install2.out" AS_IMAGE="$AS_IMAGE" || { cat "$WORK/install2.out"; fail "install.sh again failed"; }
  grep -q 'administrator: has a passkey, so ./secrets/admin_api_key is removed' "$WORK/install2.out" || { cat "$WORK/install2.out"; fail "the second run did not remove the key file"; }
  [ ! -e "$KIT/secrets/admin_api_key" ] || fail "secrets/admin_api_key is still there"
  grep -qF -- "$(sed 's/^x-api-key: //' "$WORK/old.hdr")" "$WORK/install2.out" && fail "the key appears in the installer output"
  ok "key file removed by the second run; the key is not in its output"
  ( umask 077; dc exec -T as suveren-as rotate-admin-key --email "$EMAIL" > "$WORK/rotate.out" ) || { cat "$WORK/rotate.out" | grep -v 'API key:'; fail "rotate-admin-key failed"; }
  grep -q '^The old key stopped working' "$WORK/rotate.out" || fail "rotate-admin-key did not say the old key stopped"
  ( umask 077; printf 'x-api-key: %s\n' "$(sed -n 's/^  API key:  //p' "$WORK/rotate.out")" > "$WORK/new.hdr" )
  [ "$(curl_as -o /dev/null -w '%{http_code}' -X POST -H "@$WORK/old.hdr" "https://$ASH:$PORT/api/auth/session")" = 401 ] || fail "the old key still signs in"
  [ "$(curl_as -o /dev/null -w '%{http_code}' -X POST -H "@$WORK/new.hdr" "https://$ASH:$PORT/api/auth/session")" = 200 ] || fail "the new key does not sign in"
  ok "rotate-admin-key: the new key signs in, the old one is refused (401)"
  rm -f "$WORK/old.hdr" "$WORK/new.hdr" "$WORK/rotate.out"
}

# ======================================================================================================================
variant_push() {
  local out i
  step "install.sh: push on, through a company proxy (corp-proxy:3128)"
  kit_install "$WORK/install.out" PUSH=on HTTPS_PROXY=http://corp-proxy:3128 || { cat "$WORK/install.out"; fail "install.sh failed"; }
  cat "$WORK/install.out"
  check_health
  grep -q 'push (VAPID) key generated' "$WORK/install.out" || fail "install.sh did not say it generated the push key"
  [ -s "$KIT/secrets/vapid_key" ] && [ "$(mode_of "$KIT/secrets/vapid_key")" = 444 ] || fail "secrets/vapid_key missing or mode $(mode_of "$KIT/secrets/vapid_key")"
  # The public half, computed here from the private file, must be what the server serves to phones.
  local mine served
  mine="$(node -e "const c=require('crypto');const d=require('fs').readFileSync(process.argv[1],'utf8').trim();const e=c.createECDH('prime256v1');e.setPrivateKey(Buffer.from(d,'base64url'));process.stdout.write(e.getPublicKey().toString('base64url'))" "$KIT/secrets/vapid_key")"
  served="$(curl_as "https://$ASH:$PORT/api/push/key" | node -e "process.stdout.write(String(JSON.parse(require('fs').readFileSync(0,'utf8')).key||''))")"
  [ -n "$served" ] && [ "$served" = "$mine" ] || fail "the server serves push key '$served', the key file gives '$mine'"
  ok "VAPID key made by install.sh (mode 444); the server serves its public half"
  [ "$(dc exec -T as printenv HTTPS_PROXY)" = http://corp-proxy:3128 ] || fail "the server does not get HTTPS_PROXY"
  docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(dc ps -q as)" | grep "${P}_egress" >/dev/null || fail "the server is not on the egress network"
  ok "the server has HTTPS_PROXY and the egress network"

  step "the company proxy: Squid ($P-squid), reachable from the egress network as corp-proxy"
  EXTRA_CONTAINERS+=("$P-squid"); EXTRA_NETWORKS+=("$P-corp")
  docker network create "$P-corp" >/dev/null
  docker run -d --name "$P-squid" --network "$P-corp" "$SQUID_IMAGE" >/dev/null
  docker network connect --alias corp-proxy "${P}_egress" "$P-squid"
  for i in $(seq 1 30); do
    dc exec -T as node -e "const s=require('net').connect(3128,'corp-proxy');s.on('connect',()=>process.exit(0));s.on('error',()=>process.exit(1))" 2>/dev/null && break
    sleep 1
  done
  ok "Squid listens"

  step "suveren-as push-check through the proxy: all push services reachable"
  for i in 1 2 3; do
    if out="$(dc exec -T as suveren-as push-check 2>&1)"; then break; fi
    echo "$out"; echo "(attempt $i failed; the network may be unstable, retrying)"; sleep 5
  done
  echo "$out"
  printf '%s\n' "$out" | grep -q '^3 of 3 push services reachable' || fail "push-check did not reach all push services"
  [ "$(printf '%s\n' "$out" | grep -c '^reachable .*via proxy http://corp-proxy:3128')" = 3 ] || fail "not every service was reached via the proxy"
  docker exec "$P-squid" sh -c 'cat /var/log/squid/access.log 2>/dev/null' > "$WORK/squid.log" || true
  docker logs "$P-squid" >> "$WORK/squid.log" 2>&1 || true
  grep -q 'CONNECT fcm.googleapis.com:443' "$WORK/squid.log" || fail "Squid's log shows no CONNECT to fcm.googleapis.com"
  ok "3 of 3 via the proxy; Squid logged: $(grep -o 'CONNECT [a-z.]*:443' "$WORK/squid.log" | sort -u | tr '\n' ' ')"

  step "proxy stopped: push-check fails visibly"
  docker stop "$P-squid" >/dev/null
  if out="$(dc exec -T as suveren-as push-check 2>&1)"; then echo "$out"; fail "push-check passed with the proxy stopped"; fi
  echo "$out"
  printf '%s\n' "$out" | grep -q '^0 of 3 push services reachable' || fail "push-check did not report 0 of 3"
  [ "$(printf '%s\n' "$out" | grep -c '^UNREACHABLE .*via proxy http://corp-proxy:3128')" = 3 ] || fail "not every service is reported UNREACHABLE via the proxy"
  ok "exit code non-zero, 0 of 3, each line names the proxy"

  check_no_secret_leaks signing_key db_password admin_api_key db_url vapid_key
}

# ======================================================================================================================
variant_backup_restore() {
  local FP IDS DUMP before after
  step "install.sh (bundled database, push off)"
  kit_install "$WORK/install.out" || { cat "$WORK/install.out"; fail "install.sh failed"; }
  cat "$WORK/install.out"
  check_health
  FP="$(fingerprint_of "$WORK/install.out")"
  IDS="$(dc exec -T as printenv ADMIN_USER_IDS | tr -d '[:space:]')"
  admin_header
  [ "$(admin_get_invites_status)" = 200 ] || fail "the administrator's API key does not work before the backup"
  ok "administrator $IDS; its API key works (GET /api/admin/invites 200)"

  step "backup.sh now"
  dc exec -T backup /bin/bash /backup.sh now || fail "backup now failed"
  DUMP="$(ls -t "$KIT"/backups/suveren-*.dump | head -1)"
  [ -r "$DUMP" ] || fail "the dump cannot be read by uid $(id -u)"
  ok "$(basename "$DUMP") ($(wc -c < "$DUMP" | tr -d ' ') bytes)"

  step "lose the database: compose down, delete the volume ${P}_pgdata"
  dc down >/dev/null 2>&1
  docker volume rm "${P}_pgdata" >/dev/null
  if docker volume inspect "${P}_pgdata" >/dev/null 2>&1; then fail "the volume is still there"; fi
  ok "volume deleted"

  step "restore as the README says (new empty database, pg_restore, start)"
  dc up -d db >/dev/null 2>&1
  wait_service_healthy db 120 || fail "the new database did not become healthy"
  [ "$(dc exec -T db psql -U suveren -d suveren_as -tAc "select count(*) from information_schema.tables where table_schema='public'" | tr -d '[:space:]')" = 0 ] || fail "the new database is not empty"
  dc exec -T db dropdb -U suveren --if-exists suveren_as
  dc exec -T db createdb -U suveren suveren_as
  dc cp "$DUMP" db:/tmp/r.dump >/dev/null 2>&1
  dc exec -T db pg_restore -U suveren -d suveren_as --no-owner /tmp/r.dump || fail "pg_restore failed"
  dc exec -T db rm /tmp/r.dump
  dc up -d >/dev/null 2>&1
  wait_service_healthy as 180 || fail "the server did not become healthy after the restore"
  wait_service_healthy proxy 90 || fail "the proxy did not become healthy after the restore"
  check_health
  check_schema_status
  [ "$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select count(*) from users' | tr -d '[:space:]')" = 1 ] || fail "the restored database does not hold exactly one account"
  [ "$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select id from users' | tr -d '[:space:]')" = "$IDS" ] || fail "the restored account is not $IDS"
  [ "$(admin_get_invites_status)" = 200 ] || fail "the administrator's API key does not work after the restore"
  ok "the same administrator; its API key works"
  after="$(dc exec -T as suveren-as key-fingerprint | sed -n 's/^Fingerprint (SHA-256): //p')"
  [ "$after" = "$FP" ] || fail "fingerprint after restore $after, at install $FP"
  [ "$(served_fingerprint)" = "$FP" ] || fail "the served public key has another fingerprint"
  ok "same signing key fingerprint: $FP"
  rm -f "$WORK/admin.hdr"
}

# ======================================================================================================================
variant_rerun() {
  local FP before after NEWIMG
  step "install.sh (bundled database, push on, no proxy)"
  kit_install "$WORK/install.out" PUSH=on || { cat "$WORK/install.out"; fail "install.sh failed"; }
  cat "$WORK/install.out"
  check_health
  FP="$(fingerprint_of "$WORK/install.out")"
  cp "$KIT/.env" "$WORK/env.before"; secret_sums > "$WORK/sums.before"
  container_state > "$WORK/state.before"
  cat "$WORK/state.before" | awk '{print "  " $1 " started " $3 " restarts " $4 " " $5}'

  step "install.sh again over the running install, every answer from .env"
  kit_rerun "$WORK/install2.out" AS_IMAGE="$AS_IMAGE" || { cat "$WORK/install2.out"; fail "the second install.sh failed"; }
  cat "$WORK/install2.out"
  for s in 'signing key kept' 'push key kept' 'administrator: already created'; do grep -q "$s" "$WORK/install2.out" || fail "the second run did not say '$s'"; done
  grep -q 'restarting the Authority Server' "$WORK/install2.out" && fail "the second run restarted the server (a secret changed)"
  cmp "$WORK/env.before" "$KIT/.env" || fail ".env changed"
  secret_sums | cmp - "$WORK/sums.before" || { secret_sums | diff - "$WORK/sums.before" | sed 's/ [0-9a-f]\{64\}$//'; fail "a secret file changed"; }
  container_state | cmp - "$WORK/state.before" || { container_state | diff "$WORK/state.before" - | awk '{print $1, $2, $4, $5}'; fail "a container was recreated or restarted"; }
  [ "$(fingerprint_of "$WORK/install2.out")" = "$FP" ] || fail "the fingerprint changed"
  [ "$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select count(*) from users' | tr -d '[:space:]')" = 1 ] || fail "a second account appeared"
  check_health
  ok "same .env, same secrets ($(wc -l < "$WORK/sums.before" | tr -d ' ') files), same containers (id, start time, 0 restarts), same fingerprint, 1 account"

  step "install.sh again with a different AS_IMAGE (the update path): only 'as' is recreated"
  NEWIMG="$P-as:update"; docker tag "$AS_IMAGE" "$NEWIMG"; EXTRA_TAGS+=("$NEWIMG")
  kit_rerun "$WORK/install3.out" AS_IMAGE="$NEWIMG" || { cat "$WORK/install3.out"; fail "the update run failed"; }
  diff "$WORK/env.before" "$KIT/.env" | grep '^[<>]' | grep -v '^[<>] AS_IMAGE=' && fail ".env changed beyond AS_IMAGE"
  grep -q "^AS_IMAGE=\"$NEWIMG\"$" "$KIT/.env" || fail ".env does not hold the new AS_IMAGE"
  secret_sums | cmp - "$WORK/sums.before" || fail "a secret file changed on update"
  container_state > "$WORK/state.after"
  for s in db backup; do
    [ "$(grep "^$s " "$WORK/state.after")" = "$(grep "^$s " "$WORK/state.before")" ] || fail "$s was recreated or restarted by the update"
  done
  [ "$(grep '^as ' "$WORK/state.after" | cut -d' ' -f2)" != "$(grep '^as ' "$WORK/state.before" | cut -d' ' -f2)" ] || fail "'as' was not recreated with the new image"
  [ "$(docker inspect -f '{{.Config.Image}}' "$(dc ps -q as)")" = "$NEWIMG" ] || fail "'as' does not run the new image"
  if [ "$(grep '^proxy ' "$WORK/state.after")" = "$(grep '^proxy ' "$WORK/state.before")" ]; then ok "proxy kept running"; else ok "proxy was restarted with 'as' (it depends on it)"; fi
  [ "$(fingerprint_of "$WORK/install3.out")" = "$FP" ] || fail "the fingerprint changed on update"
  [ "$(dc exec -T db psql -U suveren -d suveren_as -tAc 'select count(*) from users' | tr -d '[:space:]')" = 1 ] || fail "a second account appeared on update"
  check_health
  ok "as recreated on $NEWIMG; db and backup untouched; same secrets, same fingerprint, 1 account"

  check_no_secret_leaks signing_key db_password admin_api_key db_url vapid_key
}

# ======================================================================================================================
variant_acme_dns_config() {
  local CADDY_IMG="$P-caddy-dns:check" cfg
  step "the files install.sh writes for TLS mode 1 (DNS provider cloudflare, a placeholder token)"
  # As install.sh does in mode 1 (section 2 and 3): the template with the provider filled in, the token as a secret
  # file, COMPOSE_FILE with compose.acme-dns.yaml. The token is a placeholder: no DNS provider is called.
  sed "s/__DNS_PROVIDER__/cloudflare/" "$KIT/caddy/tls-acme-dns.caddy.template" > "$KIT/caddy/tls.caddy"
  mkdir -p "$KIT/secrets"
  for f in signing_key db_url db_password; do printf 'placeholder-%s' "$f" > "$KIT/secrets/$f"; done
  # In the shape of a Cloudflare API token (40 characters), so the plugin's own format check passes; never used.
  openssl rand -hex 20 | tr -d '\n' > "$KIT/secrets/dns_api_token"
  {
    echo "AS_IMAGE=\"$AS_IMAGE\""
    echo 'COMPOSE_FILE="compose.yaml:compose.acme-dns.yaml"'
    echo 'COMPOSE_PROFILES="bundled-db"'
    echo "COMPOSE_PROJECT_NAME=\"$P\""
    echo "AS_HOST=\"$ASH\""; echo "APP_HOST=\"$APPH\""; echo "ISSUER_NAME=\"$ISSUER\""; echo "ADMIN_EMAIL=\"$EMAIL\""
    echo "HTTPS_PORT=\"$PORT\""; echo 'BIND_ADDR="127.0.0.1"'; echo "PUBLIC_PORT_SUFFIX=\":$PORT\""
    echo "PROXY_IMAGE=\"$CADDY_IMG\""; echo 'TLS_MODE="1"'; echo 'DB_TLS="off"'
  } > "$KIT/.env"
  chmod 600 "$KIT/.env"
  dc config -q || fail "docker compose does not accept the mode 1 configuration"
  dc config --format json > "$WORK/config.json"
  node -e "
const c=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));const p=c.services.proxy,a=c.services.as;const bad=[];
if(!(p.secrets||[]).some(s=>s.source==='dns_api_token'))bad.push('the proxy does not get the dns_api_token secret');
if(!p.networks||!('public' in p.networks))bad.push('the proxy is not on the public network');
if((p.volumes||[]).some(v=>String(v.target).startsWith('/certs')))bad.push('mode 1 still mounts certificate files');
if((a.secrets||[]).some(s=>s.source==='dns_api_token'))bad.push('the Authority Server gets the DNS token');
if(a.networks&&('egress' in a.networks))bad.push('the Authority Server got a way out');
if(p.image!==process.argv[2])bad.push('proxy image '+p.image);
if(bad.length){console.error(bad.join('; '));process.exit(1)}" "$WORK/config.json" "$CADDY_IMG" || fail "the rendered mode 1 configuration is wrong"
  ok "renders: the proxy gets the DNS token (and the public network), the Authority Server gets neither, no certificate files"

  step "build the Caddy image from caddy/Dockerfile.dns-plugin.example, and check the Caddyfile with it"
  EXTRA_TAGS+=("$CADDY_IMG")
  for i in 1 2 3; do docker build -q -t "$CADDY_IMG" -f "$KIT/caddy/Dockerfile.dns-plugin.example" "$KIT/caddy" >/dev/null && break; echo "(build attempt $i failed, retrying)"; sleep 5; done
  docker image inspect "$CADDY_IMG" >/dev/null 2>&1 || fail "the example Caddy image did not build"
  docker run --rm --network none -e AS_HOST="$ASH" -e APP_HOST="$APPH" -e ACME_EMAIL="$EMAIL" \
    -v "$KIT/caddy:/etc/caddy:ro" -v "$KIT/secrets/dns_api_token:/run/secrets/dns_api_token:ro" \
    "$CADDY_IMG" caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile > "$WORK/caddy.json" 2> "$WORK/caddy.err" || { cat "$WORK/caddy.err"; fail "caddy adapt refused the mode 1 Caddyfile"; }
  node -e "
const j=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));const pol=(j.apps&&j.apps.tls&&j.apps.tls.automation&&j.apps.tls.automation.policies)||[];
const dns=pol.flatMap(p=>(p.issuers||[])).map(i=>i.challenges&&i.challenges.dns&&i.challenges.dns.provider).filter(Boolean);
if(!dns.length||!dns.every(d=>d.name==='cloudflare')){console.error('no cloudflare DNS challenge in: '+JSON.stringify(pol));process.exit(1)}
const subj=pol.flatMap(p=>p.subjects||[]);for(const h of process.argv.slice(2,4))if(!subj.includes(h)){console.error('no policy for '+h);process.exit(1)}
if(!JSON.stringify(dns).includes('/run/secrets/dns_api_token')){console.error('the DNS provider does not read /run/secrets/dns_api_token: '+JSON.stringify(dns));process.exit(1)}
console.log('ok: DNS-01 via cloudflare for '+subj.join(', ')+', token read from /run/secrets/dns_api_token')" "$WORK/caddy.json" "$ASH" "$APPH" || fail "the adapted config has no DNS-01 challenge for both names"
  docker run --rm --network none -e AS_HOST="$ASH" -e APP_HOST="$APPH" -e ACME_EMAIL="$EMAIL" \
    -v "$KIT/caddy:/etc/caddy:ro" -v "$KIT/secrets/dns_api_token:/run/secrets/dns_api_token:ro" \
    "$CADDY_IMG" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile > "$WORK/validate.out" 2>&1 || { tail -5 "$WORK/validate.out"; fail "caddy validate refused the mode 1 configuration"; }
  # validate provisions the plugin, which reads the token file at that moment and checks its shape (a placeholder that
  # is not shaped like a token is refused: "API token ... appears invalid"); it asks no CA and no DNS API.
  ok "caddy validate: $(tail -1 "$WORK/validate.out" | sed 's/.*"msg":"\([^"]*\)".*/\1/')"
  rm -f "$KIT/.env"
}

case "$V" in
  acme-dns-config) variant_acme_dns_config;;
  external-db) variant_external_db;;
  smtp) variant_smtp;;
  push) variant_push;;
  backup-restore) variant_backup_restore;;
  rerun) variant_rerun;;
esac

step "ALL CHECKS OF VARIANT $V PASSED (teardown follows)"
