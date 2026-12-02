# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository (Security tab → "Report a vulnerability").

We aim to acknowledge reports within 3 working days and to agree on a
disclosure timeline with the reporter. Fixes are released with a GitHub
Security Advisory and a CVE where applicable.

## Supported versions

Thureon has no releases yet. Once it does, the latest minor release receives
security fixes.

## Scope

In scope: everything in this repository, including the reference plugins and
Helm chart. Detector plugins built from upstream projects: we triage and forward
to the upstream project, and we rebuild and re-sign affected images.

See [docs/threat-model.md](docs/threat-model.md) for the assets and trust
boundaries Thureon defends.
