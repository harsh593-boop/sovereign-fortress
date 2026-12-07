# Security policy

## Reporting a vulnerability

Please report security problems privately, never in a public issue, pull request or discussion:
open this repository's **Security** tab and choose
[**Report a vulnerability**](../../security/advisories/new). Only the owner sees the report.
GitHub explains the steps here:
<https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability>.

A confirmed vulnerability is fixed on `main` first and disclosed afterwards in a GitHub security
advisory, crediting the reporter unless they prefer otherwise.

Helpful to include: what is affected (server, Windows client, phone profiles, tools), how to
reproduce it, and what an attacker gains. Please do not test against servers you do not run
yourself, and do not include real keys, links or addresses from anyone's setup.

## Supported versions

Only the latest commit on `main` is maintained. Fixes land there; older commits get none.

## Scope

In scope: everything in this repository, including the configuration it renders for sing-box,
AdGuard Home, WireGuard and nginx. Weaknesses in those projects themselves belong to their own
maintainers; a way this repository uses them unsafely is in scope here.

Known limits are written down in the README and in `docs/ARCHITECTURE.md` (for example, which
traffic the Windows kill switch cannot stop); reports that show one is worse than described are
welcome.
