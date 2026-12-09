#!/bin/sh
# Suveren Authority Server: install kit for Docker Compose (DRAFT).
# POSIX sh. Safe to run again: it keeps the values and secrets it already wrote and only asks what is missing.
#
#   ./install.sh              asks questions
#   ./install.sh --yes        asks nothing: every answer comes from the environment or an existing .env
#                             (names below; see .env.example), anything missing is an error
#
# Needs: docker with the compose plugin (v2.20 or newer), and the Authority Server image (pulled or loaded).
# Keys are generated with the node inside that image. Nothing but sh and docker is needed on the host.
set -eu
umask 077

cd "$(dirname "$0")"
ENVFILE=.env
YES=0
[ "${1:-}" = "--yes" ] && YES=1

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# ---- 1. docker and compose -----------------------------------------------------------------------------------
command -v docker >/dev/null 2>&1 || die "docker is not installed (or not in PATH)."
docker info >/dev/null 2>&1 || die "docker is installed but not reachable. Is the daemon running, and are you allowed to use it?"
dv="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
cv="$(docker compose version --short 2>/dev/null || true)"
[ -n "$cv" ] || die "the docker compose plugin is missing. Install Docker Compose v2.20 or newer."
cv="${cv#v}"
cmajor="${cv%%.*}"; crest="${cv#*.}"; cminor="${crest%%.*}"
if [ "$cmajor" -lt 2 ] 2>/dev/null || { [ "$cmajor" -eq 2 ] && [ "$cminor" -lt 20 ]; } 2>/dev/null; then
  die "docker compose $cv is too old; v2.20 or newer is needed."
fi
say "docker ${dv:-?}, compose $cv: ok"

# ---- 2. values: environment first, then an existing .env, then ask -------------------------------------------
# Read a value out of an existing .env without executing it.
envget() { [ -f "$ENVFILE" ] && sed -n "s/^$1=//p" "$ENVFILE" | tail -1 || true; }

# ask VAR "question" "default" : sets VAR from the environment, the old .env, or the person
ask() {
  _var=$1; _q=$2; _def=${3:-}
  eval "_cur=\${$_var:-}"
  [ -n "$_cur" ] || _cur="$(envget "$_var")"
  [ -n "$_cur" ] || _cur=$_def
  if [ "$YES" = 1 ]; then
    [ -n "$_cur" ] || die "$_var is required (set it in the environment or .env)."
    eval "$_var=\$_cur"; return
  fi
  while :; do
    printf '%s [%s]: ' "$_q" "$_cur" >&2
    IFS= read -r _a || _a=
    [ -n "$_a" ] || _a=$_cur
    [ -n "$_a" ] && break
    say "  an answer is required." >&2
  done
  eval "$_var=\$_a"
}

# choose VAR "question" "a/b" "default"
choose() {
  _var=$1; _q=$2; _opts=$3; _def=$4
  # the default is the old .env value, else the first-listed safe answer given by the caller (5th argument)
  [ -n "$_def" ] || _def=${5:-}
  ask "$_var" "$_q ($_opts)" "$_def"
  eval "_v=\$$_var"
  case "/$_opts/" in */"$_v"/*) ;; *) die "$_var must be one of: $_opts (got $_v)";; esac
}

ask AS_IMAGE "Authority Server image (exact version or digest)" "$(envget AS_IMAGE)"
case "$AS_IMAGE" in *:latest|*/suveren-authority-server) die "AS_IMAGE must name an exact version or digest, not latest.";; esac
docker image inspect "$AS_IMAGE" >/dev/null 2>&1 || { say "pulling $AS_IMAGE ..."; docker pull "$AS_IMAGE" >/dev/null || die "image $AS_IMAGE is neither loaded nor pullable (docker load it first for an offline install)."; }

say ""
say "The two hostnames below are PERMANENT: they are inside every signed ticket and every phone passkey."
say "A change later means pairing every phone again. Use real names, not IP addresses."
ask AS_HOST "Address for the Authority Server (hostname only), e.g. as.company.example" ""
ask APP_HOST "Address for the phone app (a different hostname), e.g. approve.company.example" ""
[ "$AS_HOST" != "$APP_HOST" ] || die "the two hostnames must differ."
for h in "$AS_HOST" "$APP_HOST"; do
  case "$h" in *.*) ;; *) die "'$h' is not a full hostname (needs a dot).";; esac
  case "$h" in *[!A-Za-z0-9.-]*|-*|.*|*..*) die "'$h' is not a valid hostname.";; esac
done
ask ISSUER_NAME "Company name this server signs tickets as" ""
ask ADMIN_EMAIL "First administrator's email" ""
ask HTTPS_PORT "HTTPS port to publish on this machine" 443
case "$HTTPS_PORT" in ''|*[!0-9]*) die "HTTPS_PORT must be a number.";; esac
if [ "$HTTPS_PORT" = 443 ]; then PUBLIC_PORT_SUFFIX=; else PUBLIC_PORT_SUFFIX=":$HTTPS_PORT"; fi

choose DB_MODE "Database: bundled Postgres or your own" "bundled/external" "$(envget DB_MODE)" bundled
case "$DB_MODE" in
  bundled) COMPOSE_PROFILES=bundled-db; DB_TLS=off;;
  external)
    COMPOSE_PROFILES=
    [ -n "${EXTERNAL_DB_URL:-}" ] || { [ -s secrets/db_url ] && EXTERNAL_DB_URL=$(cat secrets/db_url); } || true
    ask EXTERNAL_DB_URL "Postgres connection URL (postgres://user:password@host:5432/dbname)" ""
    case "$EXTERNAL_DB_URL" in postgres://*|postgresql://*) ;; *) die "the database URL must start with postgres://";; esac
    DB_TLS=verify;;
esac

choose EMAIL_TRANSPORT "Email" "none/smtp" "$(envget EMAIL_TRANSPORT)" none
[ -n "$EMAIL_TRANSPORT" ] || EMAIL_TRANSPORT=none
SMTP_URL=${SMTP_URL:-$(envget SMTP_URL)}   # an older .env may still hold it: it moves to secrets/smtp_url
EMAIL_FROM=${EMAIL_FROM:-$(envget EMAIL_FROM)}
if [ "$EMAIL_TRANSPORT" = smtp ]; then
  [ -n "$SMTP_URL" ] || { [ -s secrets/smtp_url ] && SMTP_URL=$(cat secrets/smtp_url); } || true
  ask SMTP_URL "SMTP URL (smtp://user:password@host:587)" ""
  case "$SMTP_URL" in smtp://*|smtps://*) ;; *) die "the SMTP URL must start with smtp:// or smtps://";; esac
  ask EMAIL_FROM "Sender address" ""
fi

choose PUSH "Push notifications to phones (needs outbound access to the push services)" "on/off" "$(envget PUSH)" on
[ -n "$PUSH" ] || PUSH=on
HTTPS_PROXY=${HTTPS_PROXY:-$(envget HTTPS_PROXY)}
NO_PROXY=${NO_PROXY:-$(envget NO_PROXY)}; [ -n "$NO_PROXY" ] || NO_PROXY="localhost,127.0.0.1,db,as,proxy"
NODE_EXTRA_CA_CERTS=${NODE_EXTRA_CA_CERTS:-$(envget NODE_EXTRA_CA_CERTS)}
VAPID_SUBJECT=${VAPID_SUBJECT:-$(envget VAPID_SUBJECT)}; [ -n "$VAPID_SUBJECT" ] || VAPID_SUBJECT="mailto:$ADMIN_EMAIL"

choose TLS_MODE "Certificates: 1 = public CA via DNS challenge, 2 = your own certificate files" "1/2" "$(envget TLS_MODE)" 2
PROXY_IMAGE=${PROXY_IMAGE:-$(envget PROXY_IMAGE)}; [ -n "$PROXY_IMAGE" ] || PROXY_IMAGE=caddy:2.8.4-alpine
mkdir -p certs secrets caddy backups
chmod 700 secrets
if [ "$TLS_MODE" = 2 ]; then
  if [ ! -f certs/server.crt ] || [ ! -f certs/server.key ]; then
    ask TLS_CERT_FILE "Path to the certificate file (PEM, full chain, covers both hostnames)" ""
    ask TLS_KEY_FILE "Path to its private key file (PEM)" ""
    [ -f "$TLS_CERT_FILE" ] && [ -f "$TLS_KEY_FILE" ] || die "certificate or key file not found."
    cp "$TLS_CERT_FILE" certs/server.crt; cp "$TLS_KEY_FILE" certs/server.key
  fi
  chmod 644 certs/server.crt; chmod 600 certs/server.key
  cp caddy/tls-byo.caddy caddy/tls.caddy
else
  ask DNS_PROVIDER "Caddy DNS plugin name (e.g. cloudflare)" ""
  case "$DNS_PROVIDER" in ""|*[!a-z0-9_.-]*) die "DNS plugin name: lower-case letters and digits only.";; esac
  [ -f secrets/dns_api_token ] || ask DNS_API_TOKEN_FILE "Path to a file holding the DNS API token" ""
  [ -f secrets/dns_api_token ] || { [ -f "$DNS_API_TOKEN_FILE" ] || die "token file not found."; cp "$DNS_API_TOKEN_FILE" secrets/dns_api_token; }
  chmod 444 secrets/dns_api_token
  sed "s/__DNS_PROVIDER__/$DNS_PROVIDER/" caddy/tls-acme-dns.caddy.template > caddy/tls.caddy
  say "Mode 1 needs a Caddy image built with the $DNS_PROVIDER plugin: caddy/Dockerfile.dns-plugin.example. PROXY_IMAGE=$PROXY_IMAGE"
fi

# ---- 3. the compose files this install uses --------------------------------------------------------------------
COMPOSE_FILE=compose.yaml
[ "$PUSH" = on ] && COMPOSE_FILE="$COMPOSE_FILE:compose.push.yaml"
[ "$DB_MODE" = external ] && COMPOSE_FILE="$COMPOSE_FILE:compose.external-db.yaml"
[ "$EMAIL_TRANSPORT" = smtp ] && COMPOSE_FILE="$COMPOSE_FILE:compose.smtp.yaml"
[ "$TLS_MODE" = 1 ] && COMPOSE_FILE="$COMPOSE_FILE:compose.acme-dns.yaml"
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-$(envget COMPOSE_PROJECT_NAME)}; [ -n "$COMPOSE_PROJECT_NAME" ] || COMPOSE_PROJECT_NAME=suveren-as
BIND_ADDR=${BIND_ADDR:-$(envget BIND_ADDR)}; [ -n "$BIND_ADDR" ] || BIND_ADDR=0.0.0.0
POSTGRES_DB=${POSTGRES_DB:-$(envget POSTGRES_DB)}; [ -n "$POSTGRES_DB" ] || POSTGRES_DB=suveren_as
POSTGRES_USER=${POSTGRES_USER:-$(envget POSTGRES_USER)}; [ -n "$POSTGRES_USER" ] || POSTGRES_USER=suveren
BACKUP_DIR=${BACKUP_DIR:-$(envget BACKUP_DIR)}; [ -n "$BACKUP_DIR" ] || BACKUP_DIR=./backups
BACKUP_HOUR=${BACKUP_HOUR:-$(envget BACKUP_HOUR)}; [ -n "$BACKUP_HOUR" ] || BACKUP_HOUR=2
BACKUP_KEEP_DAYS=${BACKUP_KEEP_DAYS:-$(envget BACKUP_KEEP_DAYS)}; [ -n "$BACKUP_KEEP_DAYS" ] || BACKUP_KEEP_DAYS=14
ADMIN_USER_IDS=${ADMIN_USER_IDS:-$(envget ADMIN_USER_IDS)}

# ---- 4. .env (mode 600) ------------------------------------------------------------------------------------------
TMP=$(mktemp ./.env.XXXXXX)
cat > "$TMP" <<EOT
# Written by install.sh. See .env.example for what each setting means.
AS_IMAGE=$AS_IMAGE
COMPOSE_FILE=$COMPOSE_FILE
COMPOSE_PROFILES=$COMPOSE_PROFILES
COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME
AS_HOST=$AS_HOST
APP_HOST=$APP_HOST
HTTPS_PORT=$HTTPS_PORT
BIND_ADDR=$BIND_ADDR
PUBLIC_PORT_SUFFIX=$PUBLIC_PORT_SUFFIX
ISSUER_NAME=$ISSUER_NAME
ADMIN_EMAIL=$ADMIN_EMAIL
ADMIN_USER_IDS=$ADMIN_USER_IDS
PROXY_IMAGE=$PROXY_IMAGE
TLS_MODE=$TLS_MODE
DB_MODE=$DB_MODE
DB_TLS=$DB_TLS
POSTGRES_DB=$POSTGRES_DB
POSTGRES_USER=$POSTGRES_USER
BACKUP_DIR=$BACKUP_DIR
BACKUP_HOUR=$BACKUP_HOUR
BACKUP_KEEP_DAYS=$BACKUP_KEEP_DAYS
EMAIL_TRANSPORT=$EMAIL_TRANSPORT
EMAIL_FROM=$EMAIL_FROM
PUSH=$PUSH
VAPID_SUBJECT=$VAPID_SUBJECT
HTTPS_PROXY=$HTTPS_PROXY
NO_PROXY=$NO_PROXY
NODE_EXTRA_CA_CERTS=$NODE_EXTRA_CA_CERTS
EOT
chmod 600 "$TMP"; mv "$TMP" "$ENVFILE"
say ".env written (mode 600)."

# ---- 5. secrets, generated here with the image's own node; never printed ------------------------------------------
# Files are mode 444 inside a 700 directory: the container runs as a different user (uid 1001), and only
# the people who can enter ./secrets can reach them from the host.
nodein() { docker run --rm --network none --entrypoint node "$AS_IMAGE" -e "$1"; }

if [ ! -s secrets/signing_key ]; then
  nodein "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))" > secrets/signing_key
  chmod 444 secrets/signing_key
  say "signing key generated (secrets/signing_key)."
else
  say "signing key kept (secrets/signing_key already exists)."
fi

if [ "$PUSH" = on ]; then
  if [ ! -s secrets/vapid_key ]; then
    nodein "const c=require('crypto');for(;;){const e=c.createECDH('prime256v1');e.generateKeys();const d=e.getPrivateKey();if(d.length===32){process.stdout.write(d.toString('base64url'));break}}" > secrets/vapid_key
    chmod 444 secrets/vapid_key
    say "push (VAPID) key generated (secrets/vapid_key)."
  else
    say "push key kept (secrets/vapid_key already exists)."
  fi
fi

if [ "$DB_MODE" = bundled ]; then
  if [ ! -s secrets/db_password ]; then
    nodein "process.stdout.write(require('crypto').randomBytes(24).toString('hex'))" > secrets/db_password
    chmod 444 secrets/db_password
  fi
  # hex only: needs no URL encoding
  DB_URL="postgres://$POSTGRES_USER:$(cat secrets/db_password)@db:5432/$POSTGRES_DB"
else
  DB_URL=$EXTERNAL_DB_URL
fi
# write_secret <file> <text>: leaves the file alone when it already holds exactly this. A changed file is written IN
# PLACE (same inode): the running container has the file mounted, and a replaced file would stay invisible to it.
SECRETS_CHANGED=0
write_secret() {
  if [ -f "$1" ]; then
    [ "$(cat "$1")" = "$2" ] && return 0
    SECRETS_CHANGED=1
    chmod 600 "$1"
  fi
  printf '%s' "$2" > "$1"
  chmod 444 "$1"
}
write_secret secrets/db_url "$DB_URL"
[ "$EMAIL_TRANSPORT" = smtp ] && write_secret secrets/smtp_url "$SMTP_URL"

# ---- 6. start ------------------------------------------------------------------------------------------------------
say ""
say "checking the configuration ..."
docker compose config -q || die "docker compose does not accept this configuration."
say "starting ..."
docker compose up -d
# the server reads its secret files at start: a changed one needs a restart
[ "$SECRETS_CHANGED" = 0 ] || { say "a secret changed: restarting the Authority Server ..."; docker compose restart as; }

wait_healthy() {  # wait_healthy <service> <label> <tries of 2 s>
  _i=0
  while :; do
    _cid="$(docker compose ps -q "$1" 2>/dev/null || true)"
    _st=
    [ -n "$_cid" ] && _st="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$_cid" 2>/dev/null || true)"
    [ "$_st" = healthy ] && return 0
    _i=$((_i + 1))
    if [ "$_i" -gt "$3" ]; then
      docker compose logs --tail 40 "$1" >&2 || true
      die "$2 did not become healthy. Log above."
    fi
    sleep 2
  done
}

say "waiting for the Authority Server to become healthy (up to 3 minutes) ..."
wait_healthy as "the Authority Server" 90
say "Authority Server: healthy."
wait_healthy proxy "the proxy" 45
say "Proxy: healthy."

# ---- 6b. the first administrator ------------------------------------------------------------------------------------
# Created once, by the command in the image. That command shows the new API key only once: it is captured here (never
# echoed, never in a log) and written to secrets/admin_api_key (mode 0400). The account's id goes into ADMIN_USER_IDS
# in .env, because the server reads who is an administrator from its environment; the server is then recreated.
# A run that finds ADMIN_USER_IDS set creates nothing.
ADMIN_KEY_FILE=secrets/admin_api_key
ADMIN_CREATED=0
if [ -n "$ADMIN_USER_IDS" ]; then
  say "administrator: already created (ADMIN_USER_IDS is set), kept."
else
  say "creating the first administrator ($ADMIN_EMAIL) ..."
  [ ! -e "$ADMIN_KEY_FILE" ] || die "$ADMIN_KEY_FILE exists but ADMIN_USER_IDS in .env is empty: an earlier run probably stopped half way. Set ADMIN_USER_IDS in .env to that account's id and run install.sh again."
  ADMIN_ERR="$(mktemp ./.admin-err.XXXXXX)"
  if ADMIN_OUT="$(docker compose exec -T as suveren-as create-admin --email "$ADMIN_EMAIL" 2>"$ADMIN_ERR")"; then
    ADMIN_KEY="$(printf '%s\n' "$ADMIN_OUT" | sed -n 's/^  API key:  //p' | head -1)"
    ADMIN_IDS_LINE="$(printf '%s\n' "$ADMIN_OUT" | sed -n 's/^  ADMIN_USER_IDS=//p' | head -1)"
    ADMIN_OUT=
    rm -f "$ADMIN_ERR"
    [ -n "$ADMIN_KEY" ] && [ -n "$ADMIN_IDS_LINE" ] || die "the create-admin command answered in a form install.sh does not know. The account may exist now: see docker compose exec as suveren-as create-admin."
    printf '%s\n' "$ADMIN_KEY" > "$ADMIN_KEY_FILE"
    chmod 400 "$ADMIN_KEY_FILE"
    ADMIN_KEY=
    ADMIN_USER_IDS=$ADMIN_IDS_LINE
    TMP=$(mktemp ./.env.XXXXXX)
    sed "s|^ADMIN_USER_IDS=.*|ADMIN_USER_IDS=$ADMIN_USER_IDS|" "$ENVFILE" > "$TMP"
    chmod 600 "$TMP"; mv "$TMP" "$ENVFILE"
    ADMIN_CREATED=1
    say "administrator created. The API key is in ./$ADMIN_KEY_FILE (mode 0400); ADMIN_USER_IDS is set in .env."
    say "recreating the Authority Server so it knows the administrator ..."
    docker compose up -d --force-recreate --no-deps as
    wait_healthy as "the Authority Server" 90
    say "Authority Server: healthy."
  else
    # the command's error text names the account, never a key
    cat "$ADMIN_ERR" >&2; rm -f "$ADMIN_ERR"
    die "could not create the first administrator. If $ADMIN_EMAIL already exists, put its id into ADMIN_USER_IDS in .env and run install.sh again."
  fi
fi

# ---- 7. fingerprint of the signing key (public part only) ----------------------------------------------------------
FP="$(docker run --rm --network none --entrypoint node -v "$(pwd)/secrets/signing_key:/k:ro" "$AS_IMAGE" -e "
const c=require('crypto'),fs=require('fs');
const seed=Buffer.from(fs.readFileSync('/k','utf8').trim(),'hex');
const k=c.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
const pub=c.createPublicKey(k).export({type:'spki',format:'der'}).subarray(-32);
const h=c.createHash('sha256').update(pub).digest('hex').toUpperCase().match(/.{4}/g).slice(0,8).join(' ');
console.log(pub.toString('hex')+'\n'+h)")"
PUBHEX="$(printf '%s\n' "$FP" | sed -n 1p)"; FPR="$(printf '%s\n' "$FP" | sed -n 2p)"

say ""
say "======================================================================"
say " Installed. The Authority Server is at https://$AS_HOST$PUBLIC_PORT_SUFFIX"
say " Phone app: https://$APP_HOST$PUBLIC_PORT_SUFFIX"
say ""
say " Signing key public part : $PUBHEX"
say " Fingerprint (SHA-256)   : $FPR"
say " Write the fingerprint down; people can check it against what their gateway shows."
say ""
say " DO NOW:"
say "  1. Copy ./secrets/signing_key to a safe place that is NOT the database backup."
say "     Lose it and every mandate and ticket this server ever signed can no longer be checked."
say "     Anyone who gets it can sign as your company."
[ "$PUSH" = on ] && say "     Keep ./secrets/vapid_key with it."
if [ "$DB_MODE" = bundled ]; then
  say "  2. Nightly database dumps are written to $BACKUP_DIR (14 days). Copy them off this machine."
else
  say "  2. You use your own Postgres: its backups are yours. Back it up as you back up your other databases."
fi
say "  3. $AS_HOST and $APP_HOST can never change. Check the DNS entries now."
if [ "$ADMIN_CREATED" = 1 ]; then
  say "  4. The first administrator's API key is in ./$ADMIN_KEY_FILE (readable by you only). It is shown nowhere else and"
  say "     cannot be recovered. Move it into your password manager, then delete the file."
fi
say "======================================================================"
