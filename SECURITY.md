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

We aim to confirm your report within 3 working days and to tell you within 14 days whether we accept it and when a fix will ship.

We agree the publication date with you. With your consent, we name you in the release notes.

## Supported versions

Security fixes go into the current release and the one before it.

Versions are numbered 0.MINOR.PATCH. Each release raises MINOR; a fix to a release raises PATCH.
For example: when 0.3.x is current, 0.2.x is the previous release.

| Version | Security fixes |
|---|---|
| current release | yes |
| previous release | yes |
| older | no — please update |

## Known limits for a self-hosting admin

- SUVEREN_SEED_DEV_USERS=1 creates a test account with a fixed key; never set it on a server people use.
- SUVEREN_TRUSTED_PROXY=vercel trusts X-Forwarded-For; set it only when Vercel is in front, or rate limits can be dodged.
- A ticket names the action type the caller sends; Suveren's gateway takes it from the connector's manifest, a raw API client can name another type of the same profile.
- Under protocol 0.7, a ticket request without an amount is not refused where the mandate sets a sum limit; the connector must refuse it (Mollie does). 0.8 mandates refuse it.

## No bug bounty

There is no paid bug bounty.
