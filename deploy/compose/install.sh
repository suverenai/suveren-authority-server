#!/bin/sh
# Suveren Authority Server: install kit for Docker Compose.
# POSIX sh. Safe to run again: it keeps the values and secrets it already wrote and only asks what is missing.
#
#   ./install.sh              asks questions
#   ./install.sh --yes        asks nothing: every answer comes from the environment or an existing .env
#                             (names below; see .env.example), anything missing is an error
#   ./install.sh --new-signing-key
#                             only for a server that already has data: allow a NEW signing key although the
#                             database may hold things signed by an old one (see the message it prints)
#
# NEVER run it again without ./secrets on a machine whose database already exists: it refuses, on purpose.
#
# Who may run it: root, or a person in the docker group. Files are made so the containers can read what they
# need either way: ./secrets and ./certs stay closed (mode 700) and the files in them that a container mounts
# are mode 444 (a mounted file is reached without going through the folder); .env is mode 600.
#
# Needs: docker with the compose plugin (v2.20 or newer), and the Authority Server image (pulled or loaded).
# Keys are generated with the node inside that image. Nothing but sh and docker is needed on the host.
set -eu
umask 077

cd "$(dirname "$0")"
ENVFILE=.env
YES=0
NEW_KEY=0
for _arg in "$@"; do
  case "$_arg" in
    --yes) YES=1;;
    --new-signing-key) NEW_KEY=1;;
    *) printf 'ERROR: unknown option %s (known: --yes, --new-signing-key)\n' "$_arg" >&2; exit 1;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
# A password prompt switches the terminal echo off; whatever happens, switch it back on.
trap '[ -t 0 ] && stty echo 2>/dev/null; rm -f "${TMP:-}" "${ADMIN_ERR:-}"; :' EXIT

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
# Read a value out of an existing .env without executing it. Values are written in double quotes with \ " $ escaped
# (see qv below); an older, unquoted line is read as it is.
envget() {
  [ -f "$ENVFILE" ] || return 0
  _ev=$(sed -n "s/^$1=//p" "$ENVFILE" | tail -1)
  case "$_ev" in
    \"*\") _ev=${_ev#\"}; _ev=${_ev%\"}; _ev=$(printf '%s' "$_ev" | sed 's/\\\(.\)/\1/g');;
  esac
  printf '%s' "$_ev"
}

# qv KEY VALUE: one .env line. Compose reads .env itself: an unquoted ` #` starts a comment, $ is expanded, quotes
# are stripped. In double quotes only \ " $ need an escape (checked against Compose v5.5.1 and the runner's version
# by scripts/selfhost-kit-check.sh with the name "Smith & Co #1 $x 'q'"). A line break cannot be written safely: refused.
qv() {
  _n=$(printf '%s' "$2" | LC_ALL=C tr -cd '\000-\037\177' | wc -c | tr -d ' ')
  [ "$_n" = 0 ] || die "$1 contains a control character (a line break or similar). Remove it and run again."
  _esc=$(printf '%s' "$2" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\$/\\$/g')
  printf '%s="%s"\n' "$1" "$_esc"
}

# read_line VAR secret?: reads one answer. A secret is read with the terminal echo off. At the end of the input it
# reads an empty answer (the default) and sets _eof: a question with no usable default then ends the run.
_eof=0
read_line() {
  if [ -n "${2:-}" ] && [ -t 0 ]; then
    stty -echo 2>/dev/null || true
    IFS= read -r _rl || [ -n "$_rl" ] || _eof=1
    stty echo 2>/dev/null || true
    printf '\n' >&2
  else
    IFS= read -r _rl || [ -n "$_rl" ] || _eof=1
  fi
  eval "$1=\$_rl"
}

# ask VAR "question" "default" [secret] [check] : sets VAR from the environment, the old .env, or the person.
# A secret is typed without echo and never shown: the prompt says "keep current" instead of the value.
# check: a function that gets the answer and either sets _ok (the value to keep) or sets _why and fails. A wrong
# answer is asked again at once, so a typing mistake never ends the run and loses the answers before it.
# With --yes a wrong value is an error.
ask() {
  _var=$1; _q=$2; _def=${3:-}; _sec=${4:-}; _chk=${5:-}
  eval "_cur=\${$_var:-}"
  [ -n "$_cur" ] || _cur="$(envget "$_var")"
  [ -n "$_cur" ] || _cur=$_def
  if [ "$YES" = 1 ]; then
    [ -n "$_cur" ] || die "$_var is required (set it in the environment or .env)."
    if [ -n "$_chk" ]; then "$_chk" "$_cur" || die "$_why"; _cur=$_ok; fi
    eval "$_var=\$_cur"; return
  fi
  while :; do
    if [ -n "$_sec" ]; then
      if [ -n "$_cur" ]; then printf '%s [keep current, or type a new one]: ' "$_q" >&2; else printf '%s: ' "$_q" >&2; fi
    else
      printf '%s [%s]: ' "$_q" "$_cur" >&2
    fi
    read_line _a "$_sec"
    [ -n "$_a" ] || _a=$_cur
    if [ -z "$_a" ]; then
      [ "$_eof" = 0 ] || die "$_var is required, but the input ended."
      say "  an answer is required." >&2; continue
    fi
    [ -n "$_chk" ] || break
    if "$_chk" "$_a"; then _a=$_ok; break; fi
    [ "$_eof" = 0 ] || die "$_why"
    say "  $_why Please try again." >&2
    [ "$_a" != "$_cur" ] || _cur=
  done
  eval "$_var=\$_a"
}

# A path typed as ~/... : the shell expands ~ only on its own command line, not inside an answer.
expand_home() {
  case "$1" in
    "~") printf '%s' "$HOME";;
    "~/"*) printf '%s/%s' "$HOME" "${1#??}";;
    *) printf '%s' "$1";;
  esac
}

# The checks for ask (see there): each sets _ok, or sets _why and fails.
chk_choice() { case "/$_opts/" in */"$1"/*) _ok=$1;; *) _why="$_var must be one of: $_opts (got $1)."; return 1;; esac; }
chk_image() {
  case "$1" in *:latest|*/suveren-authority-server) _why="the image must name an exact version or digest, not latest."; return 1;; esac
  docker image inspect "$1" >/dev/null 2>&1 || { say "pulling $1 ..." >&2; docker pull "$1" >/dev/null; } \
    || { _why="image $1 is neither loaded nor pullable. Load it first with docker load, or check the name."; return 1; }
  _ok=$1
}
chk_host() {
  case "$1" in *.*) ;; *) _why="'$1' is not a full hostname (needs a dot)."; return 1;; esac
  case "$1" in *[!A-Za-z0-9.-]*|-*|.*|*..*) _why="'$1' is not a valid hostname."; return 1;; esac
  _ok=$1
}
chk_app_host() {
  chk_host "$1" || return 1
  [ "$1" != "$AS_HOST" ] || { _why="the two hostnames must differ."; return 1; }
}
chk_port() { case "$1" in *[!0-9]*) _why="HTTPS_PORT must be a number."; return 1;; esac; _ok=$1; }
chk_db_url() { case "$1" in postgres://*|postgresql://*) _ok=$1;; *) _why="the database URL must start with postgres://"; return 1;; esac; }
chk_smtp_url() { case "$1" in smtp://*|smtps://*) _ok=$1;; *) _why="the SMTP URL must start with smtp:// or smtps://"; return 1;; esac; }
chk_file() {
  _p=$(expand_home "$1")
  [ -f "$_p" ] || { _why="the file $_p was not found."; return 1; }
  [ -r "$_p" ] || { _why="the file $_p cannot be read by you."; return 1; }
  _ok=$_p
}
chk_ca_file() {
  [ "$1" != none ] || { _ok=none; return 0; }
  chk_file "$1" || return 1
  grep -q -- '-----BEGIN CERTIFICATE-----' "$_ok" || { _why="$_ok holds no PEM certificate."; return 1; }
}
chk_dns() { case "$1" in *[!a-z0-9_.-]*) _why="DNS plugin name: lower-case letters and digits only."; return 1;; esac; _ok=$1; }

# choose VAR "question" "a/b" "default"
choose() {
  _var=$1; _q=$2; _opts=$3; _def=$4
  # the default is the old .env value, else the first-listed safe answer given by the caller (5th argument)
  [ -n "$_def" ] || _def=${5:-}
  ask "$_var" "$_q ($_opts)" "$_def" "" chk_choice
}

if [ "$YES" != 1 ]; then
  say "The Authority Server image: if you loaded it from a file with docker load, use the name docker load printed"
  say "after \"Loaded image:\". Otherwise its registry address. Both must name an exact version or digest."
fi
# default: the old .env value, else the release kit's image.ref (an AS_IMAGE in the environment still wins in ask)
_imgdef=$(envget AS_IMAGE); [ -n "$_imgdef" ] || _imgdef=$(cat image.ref 2>/dev/null || true)
ask AS_IMAGE "Authority Server image" "$_imgdef" "" chk_image

say ""
say "The two hostnames below are PERMANENT: they are inside every signed ticket and every phone passkey."
say "A change later means pairing every phone again. Use real names, not IP addresses."
ask AS_HOST "Address for the Authority Server (hostname only), e.g. as.company.example" "" "" chk_host
ask APP_HOST "Address for the phone app (a different hostname), e.g. approve.company.example" "" "" chk_app_host
ask ISSUER_NAME "Company name this server signs tickets as" ""
ask ADMIN_EMAIL "First administrator's email" ""
ask HTTPS_PORT "HTTPS port to publish on this machine" 443 "" chk_port
if [ "$HTTPS_PORT" = 443 ]; then PUBLIC_PORT_SUFFIX=; else PUBLIC_PORT_SUFFIX=":$HTTPS_PORT"; fi

DB_CA=none
choose DB_MODE "Database: bundled Postgres or your own" "bundled/external" "$(envget DB_MODE)" bundled
case "$DB_MODE" in
  bundled) COMPOSE_PROFILES=bundled-db; DB_TLS=off;;
  external)
    COMPOSE_PROFILES=
    [ -n "${EXTERNAL_DB_URL:-}" ] || { [ -s secrets/db_url ] && EXTERNAL_DB_URL=$(cat secrets/db_url); } || true
    ask EXTERNAL_DB_URL "Postgres connection URL (postgres://user:password@host:5432/dbname)" "" secret chk_db_url
    DB_TLS=verify
    # The CA that signed the database's certificate. A company CA is copied to secrets/db_ca.pem and the server checks
    # the certificate against it (compose.db-ca.yaml). "none": the certificate is checked against the public CAs.
    # A run that does not name one keeps the copy it made before.
    if [ -s secrets/db_ca.pem ] && [ -z "${DB_CA_FILE:-}" ]; then
      DB_CA=keep
    else
      ask DB_CA_FILE "Company CA that signed your database's certificate (path to a PEM file), or none if a public CA signed it" none "" chk_ca_file
      if [ "$DB_CA_FILE" = none ]; then DB_CA=none; else DB_CA=new; fi
    fi;;
esac

choose EMAIL_TRANSPORT "Email" "none/smtp" "$(envget EMAIL_TRANSPORT)" none
[ -n "$EMAIL_TRANSPORT" ] || EMAIL_TRANSPORT=none
if [ "$EMAIL_TRANSPORT" = none ]; then
  say "NOTE: without email the server cannot send anyone a link or a code. An administrator gives people their codes in person:"
  say "      to sign in, and whenever someone uses their master code (a lost computer, a new master code). See the README:"
  say "      'A server without email'."
fi
SMTP_URL=${SMTP_URL:-$(envget SMTP_URL)}   # an older .env may still hold it: it moves to secrets/smtp_url
EMAIL_FROM=${EMAIL_FROM:-$(envget EMAIL_FROM)}
if [ "$EMAIL_TRANSPORT" = smtp ]; then
  [ -n "$SMTP_URL" ] || { [ -s secrets/smtp_url ] && SMTP_URL=$(cat secrets/smtp_url); } || true
  ask SMTP_URL "SMTP URL (smtp://user:password@host:587)" "" secret chk_smtp_url
  ask EMAIL_FROM "Sender address" ""
fi

choose PUSH "Push notifications to phones (needs outbound access to the push services)" "on/off" "$(envget PUSH)" on
[ -n "$PUSH" ] || PUSH=on
HTTPS_PROXY=${HTTPS_PROXY:-$(envget HTTPS_PROXY)}
NO_PROXY=${NO_PROXY:-$(envget NO_PROXY)}; [ -n "$NO_PROXY" ] || NO_PROXY="localhost,127.0.0.1,db,as,proxy"
NODE_EXTRA_CA_CERTS=${NODE_EXTRA_CA_CERTS:-$(envget NODE_EXTRA_CA_CERTS)}
case "$HTTPS_PROXY" in
  *@*) say "WARNING: HTTPS_PROXY holds a user name and password. The server cannot read the proxy address from a secret file, so it is kept in .env (mode 600) and is passed to the server as a normal setting: anyone who may use Docker on this machine can read it with docker inspect. Use a proxy account that can do nothing else." >&2;;
esac
VAPID_SUBJECT=${VAPID_SUBJECT:-$(envget VAPID_SUBJECT)}; [ -n "$VAPID_SUBJECT" ] || VAPID_SUBJECT="mailto:$ADMIN_EMAIL"

choose TLS_MODE "Certificates: 1 = public CA via DNS challenge, 2 = your own certificate files" "1/2" "$(envget TLS_MODE)" 2
PROXY_IMAGE=${PROXY_IMAGE:-$(envget PROXY_IMAGE)}; [ -n "$PROXY_IMAGE" ] || PROXY_IMAGE=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
BACKUP_DIR=${BACKUP_DIR:-$(envget BACKUP_DIR)}; [ -n "$BACKUP_DIR" ] || BACKUP_DIR=./backups
mkdir -p certs secrets caddy "$BACKUP_DIR"
# secrets and certs: closed to everybody but the person who installed (or root). The files the containers mount
# are mode 444: they are reached as single files, without going through the folder.
chmod 700 secrets certs
# The database CA: written in place (same file), so a running server that has it mounted sees the new one at restart.
DB_CA_CHANGED=0
if [ "$DB_MODE" = external ] && [ "$DB_CA" = new ]; then
  if [ -f secrets/db_ca.pem ]; then
    cmp -s "$DB_CA_FILE" secrets/db_ca.pem || DB_CA_CHANGED=1
    chmod 600 secrets/db_ca.pem
  fi
  cat "$DB_CA_FILE" > secrets/db_ca.pem
  chmod 444 secrets/db_ca.pem
elif [ "$DB_MODE" = external ] && [ "$DB_CA" = none ] && [ -f secrets/db_ca.pem ]; then
  rm -f secrets/db_ca.pem; DB_CA_CHANGED=1
fi
# caddy/ is mounted as a folder and holds no secret: the proxy (it has no root powers) must be able to read it.
chmod 755 caddy; chmod 644 caddy/* 2>/dev/null || true
if [ "$TLS_MODE" = 2 ]; then
  if [ ! -f certs/server.crt ] || [ ! -f certs/server.key ]; then
    ask TLS_CERT_FILE "Path to the certificate file (PEM, full chain, covers both hostnames)" "" "" chk_file
    ask TLS_KEY_FILE "Path to its private key file (PEM)" "" "" chk_file
    rm -f certs/server.crt certs/server.key
    cp "$TLS_CERT_FILE" certs/server.crt; cp "$TLS_KEY_FILE" certs/server.key
  fi
  chmod 444 certs/server.crt certs/server.key
  cp caddy/tls-byo.caddy caddy/tls.caddy
  chmod 644 caddy/tls.caddy
else
  ask DNS_PROVIDER "Caddy DNS plugin name (e.g. cloudflare)" "" "" chk_dns
  [ -f secrets/dns_api_token ] || { ask DNS_API_TOKEN_FILE "Path to a file holding the DNS API token" "" "" chk_file; cp "$DNS_API_TOKEN_FILE" secrets/dns_api_token; }
  chmod 444 secrets/dns_api_token
  sed "s/__DNS_PROVIDER__/$DNS_PROVIDER/" caddy/tls-acme-dns.caddy.template > caddy/tls.caddy
  chmod 644 caddy/tls.caddy
  say "Mode 1 needs a Caddy image built with the $DNS_PROVIDER plugin: caddy/Dockerfile.dns-plugin.example. PROXY_IMAGE=$PROXY_IMAGE"
fi

# ---- 3. the compose files this install uses --------------------------------------------------------------------
COMPOSE_FILE=compose.yaml
[ "$PUSH" = on ] && COMPOSE_FILE="$COMPOSE_FILE:compose.push.yaml"
[ "$DB_MODE" = external ] && COMPOSE_FILE="$COMPOSE_FILE:compose.external-db.yaml"
[ "$DB_MODE" = external ] && [ -s secrets/db_ca.pem ] && COMPOSE_FILE="$COMPOSE_FILE:compose.db-ca.yaml"
[ "$EMAIL_TRANSPORT" = smtp ] && COMPOSE_FILE="$COMPOSE_FILE:compose.smtp.yaml"
[ "$TLS_MODE" = 1 ] && COMPOSE_FILE="$COMPOSE_FILE:compose.acme-dns.yaml"
[ "$TLS_MODE" = 2 ] && COMPOSE_FILE="$COMPOSE_FILE:compose.byo-cert.yaml"
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-$(envget COMPOSE_PROJECT_NAME)}; [ -n "$COMPOSE_PROJECT_NAME" ] || COMPOSE_PROJECT_NAME=suveren-as
BIND_ADDR=${BIND_ADDR:-$(envget BIND_ADDR)}; [ -n "$BIND_ADDR" ] || BIND_ADDR=0.0.0.0
POSTGRES_DB=${POSTGRES_DB:-$(envget POSTGRES_DB)}; [ -n "$POSTGRES_DB" ] || POSTGRES_DB=suveren_as
POSTGRES_USER=${POSTGRES_USER:-$(envget POSTGRES_USER)}; [ -n "$POSTGRES_USER" ] || POSTGRES_USER=suveren
# Rootless Docker: root in a container IS the person who installed (any other id there is a sub-id nobody on this
# machine owns), so the dumps belong to 0:0 inside.
case "$(docker info --format '{{range .SecurityOptions}}{{.}} {{end}}' 2>/dev/null)" in
  *name=rootless*) OWNER_DEFAULT=0:0;;
  *) OWNER_DEFAULT="$(id -u):$(id -g)";;
esac
BACKUP_OWNER=${BACKUP_OWNER:-$(envget BACKUP_OWNER)}; [ -n "$BACKUP_OWNER" ] || BACKUP_OWNER=$OWNER_DEFAULT
BACKUP_HOUR=${BACKUP_HOUR:-$(envget BACKUP_HOUR)}; [ -n "$BACKUP_HOUR" ] || BACKUP_HOUR=2
case "$BACKUP_HOUR" in [0-9]|0[0-9]|1[0-9]|2[0-3]) ;; *) die "BACKUP_HOUR must be a number from 0 to 23 (got $BACKUP_HOUR).";; esac
BACKUP_KEEP_DAYS=${BACKUP_KEEP_DAYS:-$(envget BACKUP_KEEP_DAYS)}; [ -n "$BACKUP_KEEP_DAYS" ] || BACKUP_KEEP_DAYS=14
ADMIN_USER_IDS=${ADMIN_USER_IDS:-$(envget ADMIN_USER_IDS)}

# ---- 4. .env (mode 600) ------------------------------------------------------------------------------------------
# Written as soon as every answer is known, before anything below can stop the run: a run that stops later (for
# example at the checks in 3b) keeps the answers, and the next run offers them and asks nothing again.
# Every value in double quotes (see qv): Compose would otherwise treat " #" as a comment, expand $x and strip quotes.
TMP=$(mktemp ./.env.XXXXXX)
{
  echo '# Written by install.sh. See .env.example for what each setting means.'
  qv AS_IMAGE "$AS_IMAGE"
  qv COMPOSE_FILE "$COMPOSE_FILE"
  qv COMPOSE_PROFILES "$COMPOSE_PROFILES"
  qv COMPOSE_PROJECT_NAME "$COMPOSE_PROJECT_NAME"
  qv AS_HOST "$AS_HOST"
  qv APP_HOST "$APP_HOST"
  qv HTTPS_PORT "$HTTPS_PORT"
  qv BIND_ADDR "$BIND_ADDR"
  qv PUBLIC_PORT_SUFFIX "$PUBLIC_PORT_SUFFIX"
  qv ISSUER_NAME "$ISSUER_NAME"
  qv ADMIN_EMAIL "$ADMIN_EMAIL"
  qv ADMIN_USER_IDS "$ADMIN_USER_IDS"
  qv PROXY_IMAGE "$PROXY_IMAGE"
  qv TLS_MODE "$TLS_MODE"
  qv DB_MODE "$DB_MODE"
  qv DB_TLS "$DB_TLS"
  qv POSTGRES_DB "$POSTGRES_DB"
  qv POSTGRES_USER "$POSTGRES_USER"
  qv BACKUP_DIR "$BACKUP_DIR"
  qv BACKUP_OWNER "$BACKUP_OWNER"
  qv BACKUP_HOUR "$BACKUP_HOUR"
  qv BACKUP_KEEP_DAYS "$BACKUP_KEEP_DAYS"
  qv EMAIL_TRANSPORT "$EMAIL_TRANSPORT"
  qv EMAIL_FROM "$EMAIL_FROM"
  qv PUSH "$PUSH"
  qv VAPID_SUBJECT "$VAPID_SUBJECT"
  qv HTTPS_PROXY "$HTTPS_PROXY"
  qv NO_PROXY "$NO_PROXY"
  qv NODE_EXTRA_CA_CERTS "$NODE_EXTRA_CA_CERTS"
} > "$TMP"
chmod 600 "$TMP"; mv "$TMP" "$ENVFILE"
say ".env written (mode 600)."

# ---- 3b. never invent a signing key for a server that may already have one -----------------------------------------
# The signing key is the server's identity. A new key on a server that already signed things makes every mandate and
# ticket from before impossible to check, and every gateway that paired with it refuse the server. So: with no
# ./secrets/signing_key, a new one is generated only when no database of this server can exist.
pgdata_exists() { docker volume inspect "${COMPOSE_PROJECT_NAME}_pgdata" >/dev/null 2>&1; }
LOST_SECRETS_HELP="Put your copy of ./secrets back (the signing key and the database password come from the backup you made at the first install) and run install.sh again."
if [ "$DB_MODE" = bundled ] && pgdata_exists; then
  [ -s secrets/db_password ] || die "the database of this server already exists (Docker volume ${COMPOSE_PROJECT_NAME}_pgdata) but ./secrets/db_password is missing. A new password would not open it. $LOST_SECRETS_HELP Your answers are kept in .env; no key was made and nothing was started."
  if [ ! -s secrets/signing_key ] && [ "$NEW_KEY" != 1 ]; then
    die "the database of this server already exists (Docker volume ${COMPOSE_PROJECT_NAME}_pgdata) but ./secrets/signing_key is missing. A new key would make everything this server signed before impossible to check, and every gateway paired with it would refuse the server. $LOST_SECRETS_HELP Only if the old key is truly gone and you accept that, run: ./install.sh --new-signing-key. Your answers are kept in .env; no key was made and nothing was started."
  fi
fi
if [ "$DB_MODE" = external ] && [ ! -s secrets/signing_key ] && [ "$NEW_KEY" != 1 ]; then
  # Ask the database itself (read-only command in the image) whether it already has this server's tables.
  # With a company CA the check uses it, exactly as the server will (the file is mounted as the server gets it).
  if [ -s secrets/db_ca.pem ]; then
    _st=$(SUVEREN_DB_URL="$EXTERNAL_DB_URL" SUVEREN_DB_TLS="$DB_TLS" docker run --rm -e SUVEREN_DB_URL -e SUVEREN_DB_TLS -e SUVEREN_DB_CA_FILE=/run/secrets/db_ca -v "$(pwd)/secrets/db_ca.pem:/run/secrets/db_ca:ro" --entrypoint suveren-as "$AS_IMAGE" schema-status 2>&1)
  else
    _st=$(SUVEREN_DB_URL="$EXTERNAL_DB_URL" SUVEREN_DB_TLS="$DB_TLS" docker run --rm -e SUVEREN_DB_URL -e SUVEREN_DB_TLS --entrypoint suveren-as "$AS_IMAGE" schema-status 2>&1)
  fi || {
    printf '%s\n' "$_st" | tail -3 >&2
    die "could not read your database to see whether it already belongs to a running server (message above). Without that check no new signing key is made. Fix the connection and run again; if you are certain the database is new and the check cannot work from here, run: ./install.sh --new-signing-key"
  }
  _applied=$(printf '%s\n' "$_st" | sed -n 's/^applied=\([0-9][0-9]*\) expected=.*/\1/p' | tail -1)
  [ -n "$_applied" ] || die "the database check answered in a form install.sh does not know. Your answers are kept in .env; no key was made and nothing was started."
  if [ "$_applied" != 0 ]; then
    die "your database already holds this server's tables ($_applied migrations) but ./secrets/signing_key is missing. A new key would make everything signed before impossible to check. $LOST_SECRETS_HELP Only if the old key is truly gone and you accept that, run: ./install.sh --new-signing-key. Your answers are kept in .env; no key was made and nothing was started."
  fi
fi

# ---- 5. secrets, generated here with the image's own node; never printed ------------------------------------------
# Files are mode 444 inside a 700 directory: the container runs as a different user (uid 1001), and only
# the people who can enter ./secrets can reach them from the host.
nodein() { docker run --rm --network none --entrypoint node "$AS_IMAGE" -e "$1"; }

if [ ! -s secrets/signing_key ]; then
  [ "$NEW_KEY" = 1 ] && say "WARNING: --new-signing-key: a NEW signing key is made. Anything signed with an older key can no longer be checked."
  nodein "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))" > secrets/signing_key
  chmod 444 secrets/signing_key
  say "signing key generated (secrets/signing_key)."
else
  say "signing key kept (secrets/signing_key already exists)."
fi

if [ "$PUSH" = on ]; then
  if [ ! -s secrets/vapid_key ]; then
    if [ "$DB_MODE" = bundled ] && pgdata_exists; then
      say "WARNING: a new push key is made on a server that already exists. Phones that enabled notifications before must enable them again." >&2
    fi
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
SECRETS_CHANGED=$DB_CA_CHANGED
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
# A step that fails shows the servers' own log first: the reason is nearly always there (port taken, bad certificate ...).
run_or_logs() {
  "$@" || { echo "--- log of the servers (last lines):" >&2; docker compose logs --tail 40 >&2 2>&1 || true; die "'$*' failed. The log is above."; }
}
say ""
say "checking the configuration ..."
docker compose config -q || die "docker compose does not accept this configuration."
say "starting ..."
# Without a terminal (a log, CI) the pull progress would print thousands of lines.
if [ -t 1 ]; then QUIET_PULL=; else QUIET_PULL=--quiet-pull; fi
run_or_logs docker compose up -d $QUIET_PULL
# the server reads its secret files at start: a changed one needs a restart
[ "$SECRETS_CHANGED" = 0 ] || { say "a secret changed: restarting the Authority Server ..."; run_or_logs docker compose restart as; }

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
# Created once, by the command in the image. That command shows the new API key only once. Its answer goes straight
# into a file (secrets/.admin-create.out, mode 600), never to the screen or a log, and the key is moved at once into
# secrets/admin_api_key (mode 0400, written whole under a temporary name, then renamed). The account's id goes into
# ADMIN_USER_IDS in .env, because the server reads who is an administrator from its environment; the server is then
# recreated. If this script is stopped anywhere in between, the next run finds the file and finishes the job.
# A run that finds ADMIN_USER_IDS set creates nothing.
ADMIN_KEY_FILE=secrets/admin_api_key
ADMIN_RAW=secrets/.admin-create.out
ADMIN_CREATED=0

finish_admin() {
  # 1. the key, first and alone: nothing else can fail before it is safe
  _k="$(sed -n 's/^  API key:  //p' "$ADMIN_RAW" | head -1)"
  [ -n "$_k" ] || die "$ADMIN_RAW holds no API key. The administrator account may exist without a saved key: see the README, 'lost administrator key'."
  if [ ! -e "$ADMIN_KEY_FILE" ]; then
    printf '%s\n' "$_k" > "$ADMIN_KEY_FILE.tmp"
    chmod 400 "$ADMIN_KEY_FILE.tmp"
    mv "$ADMIN_KEY_FILE.tmp" "$ADMIN_KEY_FILE"
  fi
  _k=
  # 2. the account id, into .env
  _ids="$(sed -n 's/^  ADMIN_USER_IDS=//p' "$ADMIN_RAW" | head -1)"
  case "$_ids" in ''|*[!0-9a-f,-]*) die "the create-admin answer holds no usable ADMIN_USER_IDS line. The key is saved in ./$ADMIN_KEY_FILE; $ADMIN_RAW is kept. Put the 'User id' from it into ADMIN_USER_IDS in .env, delete $ADMIN_RAW, run install.sh again.";; esac
  ADMIN_USER_IDS=$_ids
  TMP=$(mktemp ./.env.XXXXXX)
  # in place, so the file keeps its order (the ids hold only 0-9 a-f , - : nothing sed would read as special)
  sed "s|^ADMIN_USER_IDS=.*|$(qv ADMIN_USER_IDS "$ADMIN_USER_IDS")|" "$ENVFILE" > "$TMP"
  chmod 600 "$TMP"; mv "$TMP" "$ENVFILE"
  rm -f "$ADMIN_RAW"
  ADMIN_CREATED=1
  say "administrator created. The API key is in ./$ADMIN_KEY_FILE (mode 0400); ADMIN_USER_IDS is set in .env."
  say "recreating the Authority Server so it knows the administrator ..."
  run_or_logs docker compose up -d --force-recreate --no-deps as
  wait_healthy as "the Authority Server" 90
  say "Authority Server: healthy."
}

if [ -n "$ADMIN_USER_IDS" ]; then
  say "administrator: already created (ADMIN_USER_IDS is set), kept."
  # Once the key's administrator has a passkey, the key file is not needed here any more (the key goes on stdin, never into a log).
  if [ -e "$ADMIN_KEY_FILE" ] && docker compose exec -T as suveren-as admin-key-status < "$ADMIN_KEY_FILE" 2>/dev/null | grep -qx 'passkey: yes'; then
    rm -f "$ADMIN_KEY_FILE"
    say "administrator: has a passkey, so ./$ADMIN_KEY_FILE is removed. A new key if ever needed: docker compose exec as suveren-as rotate-admin-key --email <address>"
  fi
elif [ -e "$ADMIN_RAW" ]; then
  say "an earlier run stopped while creating the administrator: finishing it ..."
  finish_admin
else
  [ ! -e "$ADMIN_KEY_FILE" ] || die "./$ADMIN_KEY_FILE exists but ADMIN_USER_IDS in .env is empty: an earlier run stopped after saving the key and before saving the account id. Put that account's id (the 'User id' the earlier run showed) into ADMIN_USER_IDS in .env and run install.sh again. If you no longer have the id: move ./$ADMIN_KEY_FILE away and run  ADMIN_EMAIL=<another address> ./install.sh  to make another administrator."
  say "creating the first administrator ($ADMIN_EMAIL) ..."
  ADMIN_ERR="$(mktemp ./.admin-err.XXXXXX)"
  if docker compose exec -T as suveren-as create-admin --email "$ADMIN_EMAIL" > "$ADMIN_RAW" 2> "$ADMIN_ERR"; then
    rm -f "$ADMIN_ERR"
    finish_admin
  else
    # the command's error text names the account, never a key
    cat "$ADMIN_ERR" >&2; rm -f "$ADMIN_ERR" "$ADMIN_RAW"
    die "could not create the first administrator. If $ADMIN_EMAIL already has an account whose key was never saved, make another one:  ADMIN_EMAIL=<another address> ./install.sh   (README: 'lost administrator key')."
  fi
fi

# ---- 7. fingerprint of the signing key (public part only) ----------------------------------------------------------
# The server's own command prints the form a gateway shows when it pairs: SHA-256 of the 32-byte public key, upper-case
# hex in groups of four with colons (the gateway's "Key fingerprint").
FP="$(docker compose exec -T as suveren-as key-fingerprint)" || die "could not read the signing key's fingerprint from the server."
PUBHEX="$(printf '%s\n' "$FP" | sed -n 's/^Signing public key: //p' | head -1)"
FPR="$(printf '%s\n' "$FP" | sed -n 's/^Fingerprint (SHA-256): //p' | head -1)"
[ -n "$PUBHEX" ] && [ -n "$FPR" ] || die "the key-fingerprint command answered in a form install.sh does not know."

say ""
say "======================================================================"
say " Installed. The Authority Server is at https://$AS_HOST$PUBLIC_PORT_SUFFIX"
say " Phone app: https://$APP_HOST$PUBLIC_PORT_SUFFIX"
say ""
say " Signing public key     : $PUBHEX"
say " Key fingerprint (SHA-256): $FPR"
say " Write the fingerprint down. A gateway shows the same text as \"Key fingerprint\" when it pairs with this"
say " server; compare the two over a second channel (a call, not the same email)."
if [ "$EMAIL_TRANSPORT" = none ]; then
  say ""
  say " This server sends NO EMAIL. Whoever uses their master code needs a one-time code from an administrator"
  say " within 10 minutes (Users page, or on this server: docker compose exec as suveren-as recovery-code --email <address>)."
  say " Without an administrator nobody gets back in after losing their devices. README: 'A server without email'."
fi
say ""
say " DO NOW:"
say "  1. Copy ./secrets/signing_key to a safe place that is NOT the database backup."
say "     Lose it and every mandate and ticket this server ever signed can no longer be checked."
say "     Anyone who gets it can sign as your company. Never run install.sh again without ./secrets."
[ "$PUSH" = on ] && say "     Keep ./secrets/vapid_key with it."
if [ "$DB_MODE" = bundled ]; then
  say "  2. Nightly database dumps are written to $BACKUP_DIR (14 days). They are NOT encrypted and sit on this disk:"
  say "     copy them off this machine, to a place you protect as you protect the database."
else
  say "  2. You use your own Postgres: its backups are yours. Back it up as you back up your other databases."
fi
say "  3. $AS_HOST and $APP_HOST can never change. Check the DNS entries now."
if [ "$ADMIN_CREATED" = 1 ]; then
  say "  4. The first administrator's API key is in ./$ADMIN_KEY_FILE (readable by you only). It is shown nowhere else and"
  say "     cannot be recovered. Move it into your password manager, then delete the file."
fi
say "======================================================================"
