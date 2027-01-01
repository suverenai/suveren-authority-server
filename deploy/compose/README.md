# Suveren Authority Server: install on one Linux server (Docker Compose)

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
- The Authority Server image, as a registry address or as a file for `docker load`.
- Access to Docker Hub, or to a mirror of it (see "Offline mirror" below): install.sh pulls the
  Caddy and Postgres images, also when the Authority Server image comes from a file.
- Phones: they must be able to reach both names. If the server is only inside the company
  network, people connect to the company VPN first. Push notifications do not need the VPN
  (the server sends them outward), opening the app does.

## Get the kit and the image (release)

Each release `vX.Y.Z` has two parts: this kit as `suveren-as-compose-X.Y.Z.tar.gz` (with a
`SHA256SUMS` file) on the GitHub release, and the image `ghcr.io/suverenai/suveren-authority-server:X.Y.Z`.
The kit names its image by version and digest in `image.ref`; `install.sh` offers it as the answer.
There is no `latest` tag.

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

GitHub's build provenance of the same image:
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

3. **Run `./install.sh`.** It first asks for the Authority Server image. If you loaded it from a
   file, answer with the name `docker load` printed after `Loaded image:`; otherwise give the
   registry address. Both name an exact version or digest. Then it asks for the two names, the
   company name, the administrator's email, bundled or your own Postgres, email (SMTP or none),
   push on or off, and the certificate. A path may start with `~/`. A wrong answer is asked
   again. If the run stops after the questions, run it again: it offers your earlier answers,
   and Enter keeps each one. Only an address with a password in it (your own database, SMTP) is
   typed again.

   It writes `.env` (readable by you only), generates the signing key and the push key on this
   server, starts everything and waits until it is healthy. It then creates the first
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

7. **Register your passkey now.** Open `https://<AS_HOST>` in your browser, choose "Sign in with an
   API key instead" and paste the key. You land on "Register your passkey": register one with
   Touch ID, Face ID, Windows Hello or a security key, then sign in with it. Administrator actions
   (adding people, sign-in codes, administrator rights) need a passkey sign-in; the API key alone
   never reaches them. Until you register, whoever has the key can register the first passkey, so
   do it right after the install. The log on the Users page ("Administrator changes") lists every
   passkey registered.
   Then run `./install.sh` again: once the administrator has a passkey, it removes
   `secrets/admin_api_key` from the server.

   **Make the passkey with what you have:** Windows Hello or Touch ID on this computer, your phone
   (scan the QR code the browser shows; Bluetooth on), or a security key. Use the one your company's
   security rules allow.

   If the Windows Security window doesn't appear, click its flashing icon in the taskbar.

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
  the Caddyfile. This is not tested; you do it on your own.

## Everyday work

- **State:** `docker compose ps`. **Logs:** `docker compose logs -f as`.
- **Backup now:** `docker compose exec backup /bin/bash /backup.sh now`. The dump is owned by the
  person who ran install.sh, so that person can copy it off the machine. **Dumps are not
  encrypted** and sit on the same disk as the database: a copy that stays on this machine does
  not protect you from losing the machine, and anyone who can read the file reads every mandate,
  ticket and account in it. Copy dumps to a protected place off this machine.
  A dump cut off in the middle (`.suveren-*.dump.part`) is removed by the next backup after an hour.
- **Restore** (bundled database). The signing key is not in the dump: `./secrets` must be the one
  this database was made with. **Everything taken away since the dump is valid again**: a removed (lost or
  stolen) phone or computer, a replaced administrator key, a removed passkey, a removed colleague. Read *What a
  restore does to people* below before you start.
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
- **What a restore does to people.** The server goes back to the moment of the dump. People's computers and
  phones don't: they remember what came after.

  | Since the dump, the person ... | After the restore |
  |---|---|
  | changed nothing | They go on working. |
  | added a phone or computer | The new device can't sign in. The computer it was added from locks: "Your list of devices of this account does not match what this computer remembers." |
  | removed a phone or computer | **The removed device is let in again.** The phone they removed it with is refused. Their computer may lock too. |
  | gave a mandate | The server doesn't know it. It is on hold and the AI can't use it. They give a new one and press "Remove from this computer" on the old card. |
  | ended a mandate | The server lists it as active again. The computer it was ended on still refuses it. They end it again. |

  Tickets from after the dump are gone on the server. What was done stays done, but the server no longer counts
  it: that part of a limit per day, week or month can be used a second time.

  *Lose as little as possible:*
  1. Tell everybody: from now on no changes to devices, mandates or the team until you say so.
  2. Ask who since the dump removed a device (lost or stolen ones first), added one, replaced a master code, gave
     or ended a mandate, or changed a team.
  3. Stop the server (`docker compose stop as`). If the old database still answers, make a dump now
     (*Backup now*) and restore that one. Then nothing is lost.
  4. Otherwise restore the newest dump (steps above), at a time when everybody whose lost or stolen device would be
     let in sits at their computer, with their gateway updated and their master code at hand. Until they are done, the
     lost device can use their account.
  5. These people shut the lost device out at once:
     - **Their computer still opens:** on its page, under Devices, they add a phone. It must be a new one, or the
       old one after the Suveren app was deleted and installed new. On that phone, under Devices, they remove the
       lost device and the old entry of their own phone. Nothing else is lost on that computer. In a team, see *Teams*.
     - **Their computer is locked, is the lost device itself, or a newer one can't sign in:** they start over (below)
       on the computer they have now.
  6. Take away again what was taken away since the dump: administrator keys, passkeys, colleagues (we have not run
     these three). Everybody ends again the mandates they had ended.
  7. Tell everybody that they can change things again.

  *Starting over* is the way back for a person whose computer is locked. It removes every earlier device of their
  account. They need their master code and their email. If they replaced the master code after the dump, they need
  the old one (not run). Without the right master code we know of no way back into that account.

  **It needs email.** A server set up without email (`EMAIL_TRANSPORT=none`) never delivers the link, so nobody can start
  over there. Set up email first and send yourself a test mail.

  Update the gateway first. Gateway 0.58.0 and older show no button for the master code on an empty gateway.
  1. On the computer: `suveren-gateway stop`, then `suveren-gateway reset-data`. It asks to type `reset`, moves the
     gateway's data folder aside and deletes nothing. The gateway keeps which server it uses. If a command says that
     the login service runs the gateway, run `suveren-gateway service uninstall`, then `suveren-gateway stop` again.
  2. `suveren-gateway start --detach`, then `suveren-gateway open`. Press "Use your master code". The page asks for
     a new unlock password, the master code, and the link from the email. Was the login service on before? Then
     run `suveren-gateway service install` (the login service steps we have not run).
  3. Under Mandates: give the earlier mandates again, or end them.
  4. Enter the logins of the connected systems again.
  5. Delete the Suveren app from every phone of the account, install it new, and add the phone again.

  What they lose: every earlier mandate stops and is given again, the text of each is written again, and the
  logins are entered again. Data that a connector keeps on that computer (Records, for example) stays in the
  moved folder. The gateway no longer shows it, and we have not tested bringing it back.

  *Teams.* Starting over and device changes after the dump can break a team, and some of it can't be repaired today:
  - **The administrator starts over.** The team's member list was signed by a device that is gone, and the new computer
    can't check it. Nobody can be added or removed, and the administrator can give no mandate that needs an approver. We
    know of no repair today. Weigh it: starting over unlocks the administrator's computer and
    freezes the team.
  - **A member starts over.** Their new computer accepts no colleague, neither as an approver nor as an owner. The page
    shows no step that repairs it.
  - **A colleague changed devices since the dump.** Computers in the team that saw the newer device list refuse this
    person as an approver. That does not end when the person starts over.
- **API_KEY_RETIRE** (in `.env`, default `on`): a person's API key stops working once they approve
  their first dashboard passkey on a device; after that only devices and passkeys sign in. A second
  gateway, a Docker gateway or a script that still signs in with that account's API key stops working
  once the person approves a dashboard passkey. The administrator passkey of step 7 does not count.
  `off` keeps API keys working.
- **TEAM_CONFIG_SIGNED** (in `.env`, default `off`): keep it off. The gateway can't yet confirm team
  changes; turning it on blocks all team setting changes.
- **New or lost administrator key.** The key is shown once and cannot be shown again. Make
  a new one on the server:
  `docker compose exec as suveren-as rotate-admin-key --email <administrator's address>`.
  It prints the new key once; the old key stops working at once, and every sign-in made with it
  ends. The change is logged on the Users page. A gateway that keeps its local data locked with
  the old key cannot open that data any more; a computer connected with Connect is not affected.
  If install.sh stopped half way, run it again: it finishes the job (it keeps the answer of
  `create-admin` in `secrets/.admin-create.out` until the key file is saved).
- **Lost administrator passkey.** Another administrator removes your passkeys on the Users page. Then they send you a login link from the same page, and you register a new passkey. If no administrator can sign in, run `docker compose exec as suveren-as create-admin --email <new address>` and sign in as that new administrator. Your own API key no longer works once you approved a dashboard passkey on a device. To avoid this, register a second administrator (`create-admin`) before you rely on the first.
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

## Not tested yet

Not tested yet: an install by a person on a real Linux server, as root, with rootless Docker, and behind a load balancer.
