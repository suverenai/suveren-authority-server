# Security policy

## Report a vulnerability privately

Please do not report a vulnerability in a public issue, pull request or discussion.

Report it on this repository's **Security** tab: click **Report a vulnerability**.
Only the maintainers can see the report.

## What to include

- Which edition: hosted (suveren.ai) or self-hosted, and the version.
  A running server shows its version at `/api/health`.
- What an attacker can do, and what they need first (an account, a team role, network access).
- Steps to reproduce, or a proof of concept.
- Whether you have told anyone else.

Do not test against accounts or data that are not yours.

## What happens next

We confirm your report within 3 working days.
Within 14 days we tell you whether we accept it and when a fix will ship.

We agree the publication date with you. With your consent, we name you in the release notes.

## Supported versions

Security fixes go into the current release and the one before it.
The hosted edition at suveren.ai always runs the current release.

Versions are numbered 0.MINOR.PATCH. Each release raises MINOR; a fix to a release raises PATCH.
For example: when 0.3.x is current, 0.2.x is the previous release.

| Version | Security fixes |
|---|---|
| current release | yes |
| previous release | yes |
| older | no — please update |

## No bug bounty

There is no paid bug bounty.
