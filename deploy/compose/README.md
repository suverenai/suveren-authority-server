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

## Install

1. **Get the kit** onto the server and enter its folder: `cd deploy/compose`.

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
   It never prints the keys. You can run it again at any time: it keeps what exists and creates no
   second administrator.

4. **Write down the fingerprint** it prints at the end.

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
| `backup` | a database dump every night at 02:30 UTC, kept 14 days, into `./backups` | `db` only |

The server trusts exactly one proxy (`SUVEREN_TRUSTED_PROXY=1`): it reads the caller's address
from what Caddy adds, to count login and approval attempts per caller.

## Everyday work

- **State:** `docker compose ps`. **Logs:** `docker compose logs -f as`.
- **Backup now:** `docker compose exec backup /bin/bash /backup.sh now`.
- **Restore test (do it once, before you rely on it):** create a scratch database and restore
  the newest dump into it.
  `docker compose exec db createdb -U suveren restore_check`, then copy the dump in
  (`docker compose cp backups/<file> db:/tmp/r.dump`) and
  `docker compose exec db pg_restore -U suveren -d restore_check --no-owner /tmp/r.dump`.
  A restore also brings back what was revoked after the dump was made: restore only to the
  newest dump, then revoke again what was revoked since.
- **Update:** make a backup, set the new `AS_IMAGE` in `.env`, run `docker compose up -d`.
  Go back only by restoring the backup taken before and starting the previous image.
- **Change the proxy files:** `docker compose exec proxy caddy reload --config /etc/caddy/Caddyfile`.
- **Your own Postgres** (install question): it needs its own database and user, TLS, and
  version 16 or newer. You back it up yourself. Restrict the server's route to that host
  and port at your firewall.
- **Offline mirror:** pin by digest (`image@sha256:...`) in `AS_IMAGE` and `PROXY_IMAGE`; the
  Postgres image is named in `compose.yaml`.

## Open items before this is released

- The phone app in the image is built from a gateway source without the `suveren-as-url` tag, so
  the app would use its built-in address instead of yours. Must be fixed before any phone is paired.
- The registry address of the image.
