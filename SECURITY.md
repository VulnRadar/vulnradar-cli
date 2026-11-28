# Security policy

## Supported versions

Fixes go into a new release. Only the latest version of `vulnradar` on npm is
supported.

## Reporting a vulnerability

Please do not open a public issue. Email **security@vulnradar.dev** with the
subject `[SECURITY] <short description>` and include:

- what someone could do with it
- steps to reproduce it
- the CLI version (`vulnradar --version`), the Node version and the operating
  system

Leave real API keys out of the report. If a key may have leaked, revoke it under
Profile > Developer > API Keys.

Problems in vulnradar.dev itself, its scanner or its API are covered by the
[platform's security policy](https://github.com/VulnRadar/vulnradar.dev/blob/main/SECURITY.md),
which also describes what happens after a report.

## Releases

Releases made from this repository are published by
[`release.yml`](.github/workflows/release.yml) using npm trusted publishing, so
the package carries a provenance statement naming the commit and workflow that
built it. `npm audit signatures` checks it in a project that installed the CLI.
Version 0.1.1 and earlier were published before this and carry none.
