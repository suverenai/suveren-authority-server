# Suveren Authority Server: install on one Linux server (Docker Compose)

**DRAFT. The wording will be reviewed. Not yet released.**

This installs the Authority Server, its database, a TLS proxy and a nightly backup on one Linux
server. The Authority Server is the part that signs mandates and tickets for your company. The
phone approval app is served by the same container, on its own address.

## What you need before you start

- A Linux server with Docker Engine and the Docker Compose plugin (v2.20 or newer).
- **Two DNS names that will never change**, both pointing at this server, for example
  `as.company.example` and `approve.company.example`.
  The names are written into every signed ticket, and a phone passkey belongs to the phone app's
  name. A rename later means every phone is paired again. Use real names, not IP addresses.
  The names may resolve only inside your network.
- A certificate that phones and computers trust for both names (see step 2).
- The Authority Server image, as a registry address or as a file for `docker load` (offline).
- Phones: they must be able to reach both names. If the server is only inside the company
  network, people connect to the company VPN first. Push notifications do not need the VPN
  (the server sends them outward), opening the app does.

## Get the kit and the image (release)

Each release `vX.Y.Z` has two parts: this kit as `suveren-as-compose-X.Y.Z.tar.gz` (with a
`SHA256SUMS` file) on the GitHub release, and the image `ghcr.io/suverenai/suveren-authority-server:X.Y.Z`.
The kit names its image by version and digest in `image.ref`; `install.sh` offers it as the answer.
There is no `latest` tag.

**Until the repository and the image are public**, the downloads below need a GitHub login with
access (`gh release download`, `docker login ghcr.io`). Steps marked *(public only)* do not work before.

```sh
VERSION=X.Y.Z    # the release you install
REPO=https://github.com/suverenai/suveren-authority-server
curl -fLO "$REPO/releases/download/v$VERSION/suveren-as-compose-$VERSION.tar.gz"
curl -fLO "$REPO/releases/download/v$VERSION/SHA256SUMS"
sha256sum -c SHA256SUMS
tar -xzf "suveren-as-compose-$VERSION.tar.gz"
cd "suveren-as-compose-$VERSION"
IMAGE=$(cat image.ref)
```

`sha256sum -c` only shows the download is complete and unchanged. That the image comes from this
repository's release workflow shows the signature check (cosign 3 or newer):

```sh
cosign verify "$IMAGE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/suverenai/suveren-authority-server/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
docker pull "$IMAGE"
```

*(public only)* GitHub's build provenance of the same image:
`gh attestation verify "oci://$IMAGE" --repo suverenai/suveren-authority-server`.

## Install

1. **Get the kit** onto the server and enter its folder: `cd "suveren-as-compose-$VERSION"` (see
   above), or `cd deploy/compose` in a copy of the repository.

2. **Choose how the certificate is made.**
   - **Mode 2, your own certificate files (default).** One certificate (PEM, with the full chain)
     and its key, covering both names, signed by your company CA. Phones need your CA installed
     (managed phones: your MDM).
   - **Mode 1, a public certificate via DNS challenge (ACME DNS-01).** For names that exist in
     public DNS but only answer inside your network. Needs a Caddy build with the plugin for
     your DNS provider: `caddy/Dockerfile.dns-plugin.example` shows how. The kit does not build
     it for you. Names appear in public certificate logs.
   - There is no HTTP challenge: the server does not need to be reachable from the internet.

3. **Run `./install.sh`.** It asks for the two names, the company name, the administrator's
   email, bundled or your own Postgres, email (SMTP or none), push on or off, and the
   certificate. It writes `.env` (readable by you only), generates the signing key and the push
   key on this server, starts everything and waits until it is healthy. It then creates the first
   administrator and writes that account's API key to `secrets/admin_api_key` (readable by you only).
   It never prints the keys. You can run it again at any time **as long as `./secrets` is still
   there**: it keeps what exists and creates no second administrator. Run it without `./secrets`
   next to an existing database and it refuses (see "Never run install.sh again without
   ./secrets").

   Run it as root or as a person in the `docker` group. Either works: `./secrets` and `./certs`
   stay closed to everyone else on the machine, and the files the containers need are readable
   by the containers.

   Before you run it, remove proxy settings your shell has for other reasons
   (`env | grep -i proxy`, then `unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy`).
   Docker Compose reads the shell before `.env`: a variable in your shell silently beats the
   file, and install.sh would write it into `.env`.

4. **Write down the fingerprint** it prints at the end ("Key fingerprint"). It is the text a
   gateway shows as **Key fingerprint** on its Authority Server card when it pairs with this
   server: SHA-256 of the signing public key, 16 groups of four characters with colons. Compare
   the two over a second channel (a phone call, not the same email). Do not mix it up with the
   certificate fingerprint of the gateway's TLS pinning option; that is a different value.
   You can print it again any time: `docker compose exec as suveren-as key-fingerprint`.

5. **Back up the signing key now.** Copy `secrets/signing_key` (and `secrets/vapid_key` if push is
   on) to a safe place that is **not** the database backup. Without it, nothing this server ever
   signed can be checked again. Anyone who has it can sign as your company.

6. **Keep the administrator's API key.** Move `secrets/admin_api_key` into your password manager,
   then delete the file. It cannot be recovered.

## Push notifications and the network

Push is on by default. The server then needs a way out, only for push, to:

| Host | Used for |
|---|---|
| `*.push.apple.com` | iPhone |
| `fcm.googleapis.com` | Android |
| `updates.push.services.mozilla.com` | Firefox |
| `*.notify.windows.com` | Windows |

Port 443. Allow exactly these at your firewall. Behind a company proxy, set `HTTPS_PROXY` (an HTTP
CONNECT proxy) in `.env`; keep `db`, `as`, `proxy` and your own two names in `NO_PROXY`. If the
proxy opens TLS, set `NODE_EXTRA_CA_CERTS` to your CA (a file you mount into the container).
With push off, the server has no route out at all, and people open the app themselves to see
what waits for them.

An iPhone gets push only from the app on the home screen (iOS 16.4 or newer). An Android phone
needs Google Play services.

## What runs

| Part | Does | Reachable from |
|---|---|---|
| `proxy` (Caddy 2) | TLS, the two names, HSTS, request size limits | the one published port (default 443) |
| `as` | Authority Server (port 3000) and phone app (port 3001) | the proxy only |
| `db` | Postgres 16 with a named volume | `as` and `backup` only, no route to the internet |
| `backup` | a database dump every night at 02:30 UTC, kept 14 days, into `./backups` (`BACKUP_HOUR`, `BACKUP_KEEP_DAYS`, `BACKUP_DIR` in `.env`) | `db` only |

The server trusts exactly one proxy (`SUVEREN_TRUSTED_PROXY=1`): it reads the caller's address
from what Caddy adds, to count login and approval attempts per caller.

## Rules that protect the server

- **One replica only.** Run exactly one `as` container per database. Do not scale it
  (`--scale as=2`) and do not start a second stack on the same database: the scheduler runs
  inside the server, and the kit is neither built nor tested for two.
- **Never run install.sh again without `./secrets`.** The signing key is this server's
  identity. install.sh refuses to make a new one while a database of this server exists (the
  Docker volume `<project>_pgdata`, or an external database that already holds its tables). Put
  your copy of `./secrets` back. If the old key is truly gone and you accept that nothing signed
  before can be checked any more and every gateway must pair again, run
  `./install.sh --new-signing-key`.
- **Docker publishes ports around the firewall.** A port published by Docker is not filtered by
  `ufw` or `firewalld`'s normal rules (Docker writes its own rules first). Do not rely on `ufw deny`
  for the HTTPS port. Set `BIND_ADDR=127.0.0.1` in `.env` when a load balancer on this machine is
  the only way in, or restrict with rules in the `DOCKER-USER` chain, or filter in front of the
  server.
- **The caller's address matters.** The server limits login and approval attempts per caller
  address, taken from what Caddy sees. Rootless Docker (its port forwarding hides the caller) or
  a load balancer in front of Caddy make every caller look like one address: the limits then
  apply to all people together. Use rootful Docker, or a front proxy that keeps the address;
  with one in front of Caddy the kit needs `SUVEREN_TRUSTED_PROXY=2` and `trusted_proxies` in
  the Caddyfile: ask before you do that.

## Everyday work

- **State:** `docker compose ps`. **Logs:** `docker compose logs -f as`.
- **Backup now:** `docker compose exec backup /bin/bash /backup.sh now`. The dump is owned by the
  person who ran install.sh, so that person can copy it off the machine. **Dumps are not
  encrypted** and sit on the same disk as the database: a copy that stays on this machine does
  not protect you from losing the machine, and anyone who can read the file reads every mandate,
  ticket and account in it. Copy dumps to a protected place off this machine.
  A dump cut off in the middle (`.suveren-*.dump.part`) is removed by the next backup after an hour.
- **Restore** (bundled database). The signing key is not in the dump: `./secrets` must be the one
  this database was made with. A restore also brings back what was revoked after the dump was
  made: restore the newest dump, then revoke again what was revoked since.
  1. Stop the server: `docker compose stop as`.
  2. Recreate the database: `docker compose exec db dropdb -U suveren --if-exists suveren_as`, then
     `docker compose exec db createdb -U suveren suveren_as` (user and name are `POSTGRES_USER`
     and `POSTGRES_DB` in `.env`).
  3. Copy the dump in and restore it:
     `docker compose cp backups/<file> db:/tmp/r.dump`, then
     `docker compose exec db pg_restore -U suveren -d suveren_as --no-owner /tmp/r.dump`, then
     `docker compose exec db rm /tmp/r.dump`.
  4. Start the server: `docker compose start as`. At start it applies migrations the dump does
     not have yet. It refuses to start when the dump is newer than the image (the log says so):
     use the newer image.
  5. Check: `docker compose exec as suveren-as schema-status` must print `applied=N expected=N`
     with the same number twice; `docker compose ps` must show `as` healthy; sign in.
  A restore into a scratch database (`createdb restore_check`, same `pg_restore` with
  `-d restore_check`, then `dropdb restore_check`) tests a dump without touching the server. Do it once.
- **Lost administrator key.** The key is shown once and cannot be shown again. There is no
  command that gives an existing account a new key: renewing a key signs the account out of
  every gateway and makes what that gateway stored locally unreadable, so the server refuses it.
  Make another administrator instead:
  `docker compose exec as suveren-as create-admin --email <another address>`, put the new id
  after the old ones in `ADMIN_USER_IDS` in `.env` (comma separated, inside the quotes), run
  `docker compose up -d --force-recreate as`, and save the new key. Remove the old id from
  `ADMIN_USER_IDS` to take the old account's administrator rights away.
  If install.sh stopped half way, run it again: it finishes the job (it keeps the answer of
  `create-admin` in `secrets/.admin-create.out` until the key file is saved).
- **Update:** make a backup, set the new `AS_IMAGE` in `.env`, run `docker compose up -d`.
  Go back only by restoring the backup taken before and starting the previous image.
- **Postgres major version.** The bundled database is `postgres:16.x`, pinned by digest in
  `compose.yaml`. Minor and patch updates (16.x) are a change of that line and `docker compose up -d`.
  A new major version (17 and up) cannot open the old data folder: make a backup, `docker compose down`,
  remove the volume (`docker volume rm <project>_pgdata`), change the image in `compose.yaml`
  (both `db` and `backup`), `docker compose up -d db`, restore as above, start the rest. Plan a
  maintenance window; nothing else changes the major version for you.
- **Certificate renewal.** Mode 2: write the new certificate and key into the same files
  (`cat new.crt > certs/server.crt`, `cat new.key > certs/server.key`), then
  `docker compose up -d --force-recreate proxy`. (The proxy has these two files mounted one by one;
  copying a new file over them with `cp` or `mv` creates a different file the proxy would not see
  until it is recreated.) Mode 1: the proxy renews by itself while it runs; its certificates are in
  the `caddy_data` volume.
- **Change the proxy files:** `docker compose exec proxy caddy reload --config /etc/caddy/Caddyfile`.
- **Your own Postgres** (install question): it needs its own database and user, TLS, and
  version 16 or newer. If your company CA signed its certificate, install.sh asks for that CA
  (or `DB_CA_FILE=<file>` with `--yes`) and keeps a copy in `secrets/db_ca.pem`; the server then
  trusts only that CA for the database. You back it up yourself. Restrict the server's route to
  that host and port at your firewall.
- **Offline mirror:** pin by digest (`image@sha256:...`) in `AS_IMAGE` and `PROXY_IMAGE`; the
  Postgres image is named in `compose.yaml`.

## Open items before this is released

- The phone app must be built from a gateway release that has the `suveren-as-url` tag (commit
  `e6548af2`, branch `selfhost/approve-runtime-as-url`). The gateway source the Dockerfile pins
  today does not have it. The server therefore **refuses to start** with a phone app address set
  (one line in the log) rather than serve an app that would talk to the wrong server. Until the pin
  moves to a gateway release that has the tag, this image cannot run in the kit. The kit check
  (`scripts/selfhost-kit-check.sh`) builds with that commit explicitly.
- The versions pinned in the `Dockerfile` (Node) and in `compose.yaml` / `.env.example` (Caddy, Postgres)
  were looked up on 2026-12-09 and are the owner's to confirm.
- Not yet checked on a real Linux server by a person: root install, rootless Docker, a load balancer in front.
- The registry address of the image.
