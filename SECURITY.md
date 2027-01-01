# Security policy

## Report a vulnerability privately

Please do not report a vulnerability in a public issue, pull request or discussion.

Report it on this repository's **Security** tab: click **Report a vulnerability**.
Only the maintainers can see the report.
If you have no GitHub account, email development@suveren.ai.

## What to include

- The version.
  A running server shows its version at `/api/health`.
- What an attacker can do, and what they need first (an account, a team role, network access).
- Steps to reproduce, or a proof of concept.
- Whether you have told anyone else.

Do not test against accounts or data that are not yours.

## What happens next

Confirmed problems are fixed in a new version. We do not promise a time for an answer or a fix.

We agree the publication date with you. With your consent, we name you in the release notes.

## Supported versions

Security fixes go into the current release only. If you run an older one, please update.

## Known limits for a self-hosting admin

- SUVEREN_SEED_DEV_USERS=1 creates a test account with a fixed key; never set it on a server people use.
- SUVEREN_TRUSTED_PROXY=vercel trusts X-Forwarded-For; set it only when Vercel is in front, or rate limits can be dodged.
- A ticket names the action type the caller sends; Suveren's gateway takes it from the connector's manifest, a raw API client can name another type of the same profile.
- Under protocol 0.7, a ticket request without an amount is not refused where the mandate sets a sum limit; the connector must refuse it (Mollie does). 0.8 mandates refuse it.

## Known limits for a self-hosting admin

- SUVEREN_SEED_DEV_USERS=1 creates a test account with a fixed key; never set it on a server people use.
- SUVEREN_TRUSTED_PROXY=vercel trusts X-Forwarded-For; set it only when Vercel is in front, or rate limits can be dodged.
- A ticket names the action type the caller sends; Suveren's gateway takes it from the connector's manifest, a raw API client can name another type of the same profile.
- Under protocol 0.7, a ticket request without an amount is not refused where the mandate sets a sum limit; the connector must refuse it (Mollie does). 0.8 mandates refuse it.

## No bug bounty

There is no paid bug bounty.
