#!/usr/bin/env bash
# Self-hosted image check: build the Docker image, start it with NO internet
# next to a bundled Postgres, and check it. Same script in CI and locally.
#
#   scripts/selfhost-image-check.sh [prefix]
#
# Needs Docker, node and openssl on the machine running it (node and openssl only for the key check and
# the random database password). Everything it creates is named <prefix>-* (default
# selfhost-ci) and removed at the end, also on failure.
set -euo pipefail

cd "$(dirname "$0")/.."
P="${1:-selfhost-ci}"
IMAGE="$P-as:check"
NET="$P-net"
DB="$P-db"
AS="$P-as"
APPC="$P-app"
DBNAME=suveren_as
# The address the "company" gives its server at `docker run` (never known to the image at build time).
PUBLIC_URL="https://as.selfhost-ci.test"
# The phone app's own address (SUVEREN_APP_ORIGIN): its presence switches the app server on port 3001 on. Given to a
# second container below, so that a refusal to start (a build without the suveren-as-url tag) cannot hide the other checks.
APP_ORIGIN="https://approve.selfhost-ci.test"
DBPASS="$(openssl rand -hex 16)"
WORK="$(mktemp -d)"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- FAILED (exit $status). AS container log (last 60 lines):"
    docker logs --tail 60 "$AS" 2>&1 || true
  fi
  docker rm -f "$AS" "$AS-bad" "$APPC" "$DB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker rmi "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

step() { echo; echo "=== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# Run a node snippet inside the AS container (an internal Docker network
# publishes no ports, so the checks go in from the inside).
in_as() { docker exec "$AS" node -e "$1"; }
in_app() { docker exec "$APPC" node -e "$1"; }

step "build image"
docker build -t "$IMAGE" .

step "internal network (no route to the internet) + Postgres"
docker network create --internal "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD="$DBPASS" -e POSTGRES_DB="$DBNAME" \
  postgres:16 >/dev/null
for i in $(seq 1 60); do
  docker exec "$DB" pg_isready -U postgres -d "$DBNAME" >/dev/null 2>&1 && break
  [ "$i" = 60 ] && fail "Postgres did not become ready"
  sleep 1
done
# The image's postgres entrypoint restarts once after init; wait for the final server.
sleep 3
for i in $(seq 1 30); do
  docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc 'select 1' >/dev/null 2>&1 && break
  [ "$i" = 30 ] && fail "Postgres not accepting queries"
  sleep 1
done

step "signing key file (test key, generated here)"
openssl rand -hex 32 > "$WORK/signing_key"
chmod 0444 "$WORK/signing_key"   # the image runs as uid 1001; this key signs nothing real

step "start the Authority Server (self-hosted edition)"
docker run -d --name "$AS" --network "$NET" \
  -v "$WORK/signing_key:/run/secrets/signing_key:ro" \
  -e SUVEREN_EDITION=self-hosted \
  -e SUVEREN_PUBLIC_URL="$PUBLIC_URL" \
  -e SUVEREN_ISSUER_NAME="Selfhost CI Company" \
  -e SUVEREN_TRUSTED_PROXY=none \
  -e SUVEREN_DB_URL="postgres://postgres:$DBPASS@$DB:5432/$DBNAME" \
  -e SUVEREN_DB_TLS=off \
  -e SUVEREN_SIGNING_KEY_FILE=/run/secrets/signing_key \
  "$IMAGE" >/dev/null

for i in $(seq 1 60); do
  in_as "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null && break
  [ "$i" = 60 ] && fail "/api/health never became ok"
  sleep 1
done

step "check: migrations were applied at start, before any request (no request other than the health probe has been made)"
ls apps/as/migrations | grep '\.sql$' | sort > "$WORK/expected.txt"
docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc 'select version from schema_migrations order by version' | sort > "$WORK/actual.txt"
if ! diff "$WORK/expected.txt" "$WORK/actual.txt"; then
  fail "schema_migrations differs from apps/as/migrations right after start (diff above: < files, > database)"
fi
EXPECTED_MIGRATIONS="$(wc -l < "$WORK/actual.txt" | tr -d ' ')"
echo "ok: $EXPECTED_MIGRATIONS migrations applied at start, none missing"
docker logs "$AS" > "$WORK/as.log" 2>&1
grep -q "^\[suveren\] applied $EXPECTED_MIGRATIONS migrations" "$WORK/as.log" || fail "start.js did not log that it applied the migrations"
migr_line="$(grep -n '^\[suveren\] applied' "$WORK/as.log" | head -1 | cut -d: -f1)"
srv_line="$(grep -n -i -E 'ready|Listening|Starting' "$WORK/as.log" | grep -v suveren | head -1 | cut -d: -f1 || true)"
[ -z "$srv_line" ] || [ "$migr_line" -lt "$srv_line" ] || fail "the migrations were applied after the server began to start"
echo "ok: logged before the server's own start-up lines"

step "check: no internet from inside the AS container"
if in_as "const t=setTimeout(()=>process.exit(1),8000);fetch('https://example.com').then(()=>process.exit(0)).catch(()=>process.exit(1))" 2>/dev/null; then
  fail "the AS container reached the internet; the network is not isolated"
fi
echo "ok: https://example.com unreachable"

step "check: /api/health ok with the version"
EXPECTED_VERSION="$(node -p "require('./apps/as/package.json').version")"
HEALTH="$(in_as "fetch('http://127.0.0.1:3000/api/health').then(r=>r.text()).then(t=>console.log(t))")"
echo "$HEALTH"
echo "$HEALTH" | node -e "
const h=JSON.parse(require('fs').readFileSync(0,'utf8'));
if(h.status!=='ok'||h.version!==process.argv[1]||!h.checks.store||!h.checks.signingKey||!h.checks.config){console.error('bad health');process.exit(1)}
const m=h.migrations;
if(!m||m.applied!==m.expected||m.expected!==Number(process.argv[2])){console.error('bad migrations in health: '+JSON.stringify(m));process.exit(1)}
" "$EXPECTED_VERSION" "$EXPECTED_MIGRATIONS" || fail "health is not ok / wrong version (expected $EXPECTED_VERSION) / migrations not applied=expected"
echo "ok: status ok, version $EXPECTED_VERSION, migrations $EXPECTED_MIGRATIONS of $EXPECTED_MIGRATIONS"

step "check: public key route answers and matches the key file"
PUB="$(in_as "fetch('http://127.0.0.1:3000/api/as/pubkey').then(r=>r.text()).then(t=>console.log(t))")"
echo "$PUB" | node -e "
const fs=require('fs'),c=require('crypto');
const j=JSON.parse(fs.readFileSync(0,'utf8'));
const seed=Buffer.from(fs.readFileSync(process.argv[1],'utf8').trim(),'hex');
const pk=c.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
const want=c.createPublicKey(pk).export({type:'spki',format:'der'}).subarray(-32).toString('hex');
if(j.publicKey!==want){console.error('publicKey does not match the key file');process.exit(1)}
console.log('ok: publicKey matches the key file ('+want+')');
fs.writeFileSync(process.argv[2],want);
" "$WORK/signing_key" "$WORK/pub.hex" || fail "/api/as/pubkey did not return a public key"

step "check: /api/profiles answers (first request that needs the app initialised)"
CODE="$(in_as "fetch('http://127.0.0.1:3000/api/profiles').then(r=>console.log(r.status))")"
[ "$CODE" = 200 ] || fail "/api/profiles answered $CODE (expected 200)"

step "check: pages carry the run-time address, never suveren.ai (canonical/og tags, also the 404 page)"
for P in /login /this-page-does-not-exist; do
  in_as "fetch('http://127.0.0.1:3000$P').then(r=>r.text()).then(t=>console.log(t))" > "$WORK/page.html"
  node -e "
const html=require('fs').readFileSync(process.argv[1],'utf8');
const pub=process.argv[2], path=process.argv[3];
const tags=(html.match(/<(meta|link)\\b[^>]*>/g)||[]).filter(t=>/canonical|og:|twitter:|metadataBase|alternate/.test(t));
if(tags.length===0){console.error('no canonical/og tags found in '+path+' (page not rendered?)');process.exit(1)}
const bad=tags.filter(t=>/suveren\\.ai/i.test(t));
if(bad.length){console.error('suveren.ai in tags of '+path+':\\n'+bad.join('\\n'));process.exit(1)}
if(!tags.some(t=>t.includes(pub))){console.error('the public address '+pub+' is not in the tags of '+path);process.exit(1)}
console.log('ok: '+path+' ('+tags.length+' tags, address '+pub+', no suveren.ai)')
" "$WORK/page.html" "$PUBLIC_URL" "$P" || fail "wrong address in the head of $P"
done

step "check: browser origins (own address echoed, strangers refused) and noindex"
CORS="$(in_as "fetch('http://127.0.0.1:3000/api/as/pubkey',{headers:{origin:'https://evil.example'}}).then(r=>console.log(r.headers.get('access-control-allow-origin')+' '+r.headers.get('x-robots-tag')))")"
[ "$CORS" = "$PUBLIC_URL noindex" ] || fail "stranger origin: expected '$PUBLIC_URL noindex', got '$CORS'"
CORS="$(in_as "fetch('http://127.0.0.1:3000/api/as/pubkey',{headers:{origin:'$PUBLIC_URL'}}).then(r=>console.log(r.headers.get('access-control-allow-origin')))")"
[ "$CORS" = "$PUBLIC_URL" ] || fail "own origin not echoed: got '$CORS'"
echo "ok: allow-origin is the company address, noindex set"

step "check: health names the gateway source the phone app was built from (approve_app)"
EXPECTED_SHA="$(sed -n 's/^ARG GATEWAY_SHA=//p' Dockerfile | head -1)"
echo "$HEALTH" | node -e "
const h=JSON.parse(require('fs').readFileSync(0,'utf8'));
const a=h.approve_app;
if(!a||a.sha!==process.argv[1]||!a.ref){console.error('bad approve_app: '+JSON.stringify(a));process.exit(1)}
console.log('ok: approve_app '+JSON.stringify(a))
" "$EXPECTED_SHA" || fail "health does not report approve_app with the pinned gateway sha"

step "check: the phone app (SUVEREN_APP_ORIGIN set): served when the build has the suveren-as-url tag, REFUSED when it has not"
docker logs "$AS" > "$WORK/as.log" 2>&1
grep -q "phone app not served (SUVEREN_APP_ORIGIN is not set)" "$WORK/as.log" || fail "start.js did not log that the phone app is off without SUVEREN_APP_ORIGIN"
HAS_TAG="$(docker run --rm --entrypoint grep "$IMAGE" -c 'name="suveren-as-url"' /app/approve-dist/index.html || true)"
docker run -d --name "$APPC" --network "$NET" \
  -v "$WORK/signing_key:/run/secrets/signing_key:ro" \
  -e SUVEREN_EDITION=self-hosted \
  -e SUVEREN_PUBLIC_URL="$PUBLIC_URL" \
  -e SUVEREN_APP_ORIGIN="$APP_ORIGIN" \
  -e SUVEREN_ISSUER_NAME="Selfhost CI Company" \
  -e SUVEREN_TRUSTED_PROXY=none \
  -e SUVEREN_DB_URL="postgres://postgres:$DBPASS@$DB:5432/$DBNAME" \
  -e SUVEREN_DB_TLS=off \
  -e SUVEREN_SIGNING_KEY_FILE=/run/secrets/signing_key \
  "$IMAGE" >/dev/null
if [ "${HAS_TAG:-0}" = 0 ]; then
  echo "the phone app in this image has no suveren-as-url tag (the pinned gateway source predates it): the server must refuse to start"
  for i in $(seq 1 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$APPC")" = false ] && break
    [ "$i" = 60 ] && fail "the server kept running with a phone app that has no suveren-as-url tag"
    sleep 1
  done
  [ "$(docker inspect -f '{{.State.ExitCode}}' "$APPC")" = 1 ] || fail "the refusal did not exit with 1"
  docker logs "$APPC" > "$WORK/app.log" 2>&1
  [ "$(grep -c 'phone app not served' "$WORK/app.log")" = 1 ] || { cat "$WORK/app.log"; fail "expected exactly one refusal line"; }
  grep -q "^\[suveren\] phone app not served: this build has no suveren-as-url tag" "$WORK/app.log" || { cat "$WORK/app.log"; fail "the refusal line is wrong"; }
  if grep -q "phone app served on port" "$WORK/app.log"; then fail "the phone app was served although it has no tag"; fi
  echo "ok: refused to start (exit 1) with one line; the 3001 server checks need a build with the tag and run when the pin has one (unit tests: app-server.test.ts, selfhost-start.test.ts)"
else
  for i in $(seq 1 30); do
    in_app "fetch('http://127.0.0.1:3001/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null && break
    [ "$i" = 30 ] && fail "port 3001 never answered (SUVEREN_APP_ORIGIN is set)"
    sleep 1
  done
  docker logs "$APPC" > "$WORK/app.log" 2>&1
  grep -q "phone app served on port 3001" "$WORK/app.log" || fail "start.js did not log that the phone app is served"
  in_app "
const net=require('node:net');
function raw(p,m){return new Promise((res,rej)=>{const s=net.connect(3001,'127.0.0.1',()=>s.write((m||'GET')+' '+p+' HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n'));let d='';s.on('data',c=>d+=c);s.on('error',rej);s.on('close',()=>res(d))})}
(async()=>{
  const idx=await raw('/');
  if(!/^HTTP\\/1.1 200/.test(idx))throw new Error('index not 200');
  if(!idx.includes('<html'))throw new Error('index is not html');
  if(!idx.includes('content=\"$PUBLIC_URL\"'))throw new Error('meta tag not filled with $PUBLIC_URL');
  const csp=(idx.match(/content-security-policy: ([^\\r]*)/i)||[])[1]||'';
  if(!csp.includes(\"connect-src 'self' $PUBLIC_URL;\"))throw new Error('CSP does not name the AS origin: '+csp);
  if(!/strict-transport-security: max-age=63072000; includeSubDomains/i.test(idx))throw new Error('no HSTS');
  const post=await raw('/','POST');
  if(!/^HTTP\\/1.1 405/.test(post))throw new Error('POST not 405: '+post.split('\\r\\n')[0]);
  for(const p of ['/../package.json','/..%2f..%2fserver.js','/%2e%2e/%2e%2e/server.js','/assets/../../server.js']){
    const r=await raw(p);
    if(r.includes('createRequire')||r.includes('\"name\"')||r.includes('NextServer'))throw new Error('traversal leaked a file for '+p);
  }
  console.log('ok: index 200, meta tag filled, CSP names $PUBLIC_URL, HSTS, POST 405, traversal returns no file');
})().catch(e=>{console.error(e.message);process.exit(1)});
" || fail "phone app server checks failed"
fi
docker rm -f "$APPC" >/dev/null 2>&1 || true

step "check: the suveren-as command in the container (plain node, no tsx)"
FP_WANT="$(node -e "
const c=require('crypto');
const d=c.createHash('sha256').update(Buffer.from(require('fs').readFileSync(process.argv[1],'utf8'),'hex')).digest('hex').toUpperCase();
console.log(d.match(/.{1,4}/g).join(':'))" "$WORK/pub.hex")"
docker exec "$AS" suveren-as key-fingerprint > "$WORK/cli.out" || fail "suveren-as key-fingerprint failed"
grep -q "Fingerprint (SHA-256): $FP_WANT" "$WORK/cli.out" || { cat "$WORK/cli.out"; fail "key-fingerprint differs from the SHA-256 of the signing public key ($FP_WANT)"; }
if grep -q "$(cat "$WORK/signing_key")" "$WORK/cli.out"; then fail "key-fingerprint printed the signing seed"; fi
echo "ok: key-fingerprint $FP_WANT"

docker exec "$AS" suveren-as migrate > "$WORK/cli.out" || fail "suveren-as migrate failed"
grep -q "Nothing to apply: all $EXPECTED_MIGRATIONS migrations are already applied." "$WORK/cli.out" || { cat "$WORK/cli.out"; fail "migrate did not report a current database"; }
echo "ok: migrate reports nothing to apply"

for KIND in signing vapid; do
  KF="/tmp/ci-$KIND-key"
  docker exec "$AS" suveren-as "generate-$KIND-key" "$KF" > "$WORK/cli.out" || { cat "$WORK/cli.out"; fail "generate-$KIND-key failed"; }
  [ "$(docker exec "$AS" stat -c %a "$KF")" = 400 ] || fail "generate-$KIND-key: the file is not mode 0400"
  SECRET="$(docker exec "$AS" cat "$KF")"
  [ -n "$SECRET" ] || fail "generate-$KIND-key wrote an empty file"
  if grep -qF "$SECRET" "$WORK/cli.out"; then fail "generate-$KIND-key printed the secret key"; fi
  if docker exec "$AS" suveren-as "generate-$KIND-key" "$KF" >/dev/null 2>&1; then fail "generate-$KIND-key overwrote an existing key file"; fi
  [ "$(docker exec "$AS" cat "$KF")" = "$SECRET" ] || fail "generate-$KIND-key changed an existing key file"
done
echo "ok: generate-signing-key and generate-vapid-key write 0400 files, print no secret, refuse to overwrite"

docker exec "$AS" suveren-as create-admin --email ci-admin@selfhost-ci.test --name "CI Admin" > "$WORK/cli.out" || { echo "create-admin failed"; fail "suveren-as create-admin failed"; }
grep -q "^  ADMIN_USER_IDS=" "$WORK/cli.out" || fail "create-admin did not print the ADMIN_USER_IDS line"
[ "$(docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc "select count(*) from users where email = 'ci-admin@selfhost-ci.test'")" = 1 ] || fail "create-admin did not create the account"
echo "ok: create-admin created the account and printed the ADMIN_USER_IDS line"

if docker exec "$AS" suveren-as backup /tmp/x >/dev/null 2>&1; then fail "backup should not exist in this image"; fi
echo "ok: backup/restore are refused with the reason (database tools live with the database)"

PC_STATUS=0
docker exec "$AS" suveren-as push-check > "$WORK/cli.out" 2>&1 || PC_STATUS=$?
[ "$PC_STATUS" = 1 ] || { cat "$WORK/cli.out"; fail "push-check should exit 1 with no route out (got $PC_STATUS)"; }
[ "$(grep -c '^UNREACHABLE ' "$WORK/cli.out")" = 3 ] || { cat "$WORK/cli.out"; fail "push-check did not report the three push services as unreachable"; }
echo "ok: push-check reports all three push services unreachable on the isolated network"

step "check: the scheduler logs a run only when it changed something (and failures), not every minute"
for i in $(seq 1 30); do
  docker logs "$AS" 2>&1 | grep -q '^\[scheduler\] started: ' && break
  [ "$i" = 30 ] && fail "the scheduler did not announce itself"
  sleep 1
done
docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc "insert into rate_limit_buckets (key, bucket, count, expires_at) values ('ip:203.0.113.9', 1, 1, extract(epoch from now())::bigint - 100)" >/dev/null
for i in $(seq 1 90); do
  docker logs "$AS" 2>&1 | grep -q '^\[scheduler\] housekeeping ok in [0-9]* ms: rate_limit_buckets=1 ' && break
  [ "$i" = 90 ] && fail "the housekeeping run that deleted an expired row was not logged within 90 s"
  sleep 1
done
docker logs "$AS" 2>&1 | grep '^\[scheduler\]' > "$WORK/sched.log"
cat "$WORK/sched.log"
if grep -E ' ok in [0-9]+ ms: (rate_limit_buckets=0 pending_registrations=0 resend_cooldowns=0 waitlist_entries=0|content=0 backstop=0 passkey_requests=0|sent=0|done)$' "$WORK/sched.log"; then
  fail "the scheduler logged a run that changed nothing"
fi
if grep -q ' skipped: ' "$WORK/sched.log"; then fail "the scheduler logged a skipped run"; fi
echo "ok: the run that deleted a row is logged; runs that found nothing are not (the hourly 'alive' line is covered by the unit test)"

step "check: a database ahead of this image makes the next start refuse"
docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc "insert into schema_migrations (version) values ('9999_from_a_newer_image.sql')" >/dev/null
docker restart "$AS" >/dev/null
for i in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' "$AS")" = false ] && break
  [ "$i" = 30 ] && fail "the server kept running on a database with a migration it does not know"
  sleep 1
done
[ "$(docker inspect -f '{{.State.ExitCode}}' "$AS")" != 0 ] || fail "the refusal exited 0"
docker logs --since 20s "$AS" > "$WORK/refuse.log" 2>&1
grep -q "Refusing to start: the database holds 1 migration this image does not know (9999_from_a_newer_image.sql)" "$WORK/refuse.log" || { cat "$WORK/refuse.log"; fail "the refusal line is missing"; }
echo "ok: refused with exit $(docker inspect -f '{{.State.ExitCode}}' "$AS")"
docker exec "$DB" psql -U postgres -d "$DBNAME" -tAc "delete from schema_migrations where version = '9999_from_a_newer_image.sql'" >/dev/null
docker start "$AS" >/dev/null
for i in $(seq 1 60); do
  in_as "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null && break
  [ "$i" = 60 ] && fail "the server did not start again after the extra migration row was removed"
  sleep 1
done
echo "ok: starts again once the database matches the image"

step "check: the server refuses to start without the required settings (SUVEREN_ALLOW_EPHEMERAL does not stand in for a key)"
docker run -d --name "$AS-bad" --network "$NET" \
  -e SUVEREN_EDITION=self-hosted -e SUVEREN_DB_URL="postgres://postgres:$DBPASS@$DB:5432/$DBNAME" -e SUVEREN_DB_TLS=off \
  -e SUVEREN_ALLOW_EPHEMERAL=1 "$IMAGE" >/dev/null
for i in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' "$AS-bad")" = false ] && break
  [ "$i" = 30 ] && fail "the server kept running without SUVEREN_PUBLIC_URL / SUVEREN_ISSUER_NAME / SUVEREN_TRUSTED_PROXY"
  sleep 1
done
docker logs "$AS-bad" > "$WORK/bad.log" 2>&1
for V in SUVEREN_PUBLIC_URL SUVEREN_ISSUER_NAME SUVEREN_TRUSTED_PROXY "No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE"; do
  grep -q "$V" "$WORK/bad.log" || { cat "$WORK/bad.log"; fail "the refusal does not name $V"; }
done
echo "ok: refused, naming every missing setting, the signing key included"

step "ALL CHECKS PASSED"
