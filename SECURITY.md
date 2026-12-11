# Security Policy

## Supported Versions

Security fixes are made on `main`. If you run DNS Root Zone Diff from a tagged
release, use the [latest stable release](https://github.com/yuuturn/dns-root-zone-diff/releases/latest).
Older releases are not routinely patched. You can still report an issue found
in an older release; tell us which version was affected.

## Reporting a Vulnerability

[Report a vulnerability privately on GitHub](https://github.com/yuuturn/dns-root-zone-diff/security/advisories/new).
Do not disclose vulnerability details in public issues, pull requests, or social
media posts. Use [GitHub Issues](https://github.com/yuuturn/dns-root-zone-diff/issues)
for ordinary bugs that have no security impact.

This policy covers the project's data ingestion and processing, Web UI and API,
notification integrations, and the project's [public diff viewer](https://dns-root-zone-diff.yfujii.net/).
Report vulnerabilities in upstream DNS/IANA services or third-party platforms
directly to their operators, unless the issue is in how this project uses them.
Do not test against the public deployment or send test notifications to the
project's live channels. Use a local instance with dummy credentials instead.

Please include:

- The affected component and release or commit, if known.
- What happened, the potential impact, and any relevant configuration or setup.
- Steps to reproduce locally, if available, and any relevant redacted logs.

Do not include real credentials, OAuth tokens, Slack webhook URLs, Bluesky app
passwords, or an unredacted `config.yaml`.

We review reports and follow up through GitHub as time allows. There is no
guaranteed response or fix timeline. If we confirm a vulnerability, we will
coordinate disclosure through the private report.
