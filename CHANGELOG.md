# Changelog

Changes to the `vulnradar` package. History before the move to this repository
is in [VulnRadar/vulnradar.dev](https://github.com/VulnRadar/vulnradar.dev).

## 0.4.2 - 2027-01-01

### Fixed

- When the API refuses to show a scan the CLI has started, the message gives the
  API's reason, such as a key without permission to read scans, and the `--json`
  document has its `statusCode`. Before, neither gave the reason.
- A report download that fails with a server error or a dropped connection is
  tried twice more. Before, one `502` from a proxy made a run whose scan passed
  exit `2`.
- An API base that ends in a slash works, in `--api-base` and in
  `VULNRADAR_API_BASE`. Before, the scan could fail to start with a message about
  the API version.

### Security

- An API base that is not a whole `http` or `https` URL is refused before
  anything is sent. Before, `http://` alone passed the check for plain http, and
  the API key could go unencrypted to a host named `scan`.

## 0.4.1 - 2026-12-26

### Added

- Plain names for the two coverage areas VulnRadar 4.1 adds, `crawl-page-limit`
  and `crawl-named-pages`. The first means the site has more pages than one scan
  may read. `--crawl` with `--fail-on-incomplete` exits `3` on it, so a large
  site that passed on 4.0 can stop passing on a 4.1 server.

## 0.4.0 - 2026-12-24

This release speaks API v4 and needs a VulnRadar server on 4.0 or later. A
self-hosted server still on 3.9 can keep using 0.3.0, or pass `--api-base`
ending in `/api/v3` to this release, which still reads v3 replies. vulnradar.dev
keeps serving v3 for six months after 4.0, with deprecation headers. v3 may
pause briefly near the end.

### Changed

- The default API base is `https://vulnradar.dev/api/v4`.
- The license is stated precisely, as GPL-3.0-only, with a copyright notice.
- The help text and the README say that you are responsible for what you scan,
  and link the scanning responsibility section of the acceptable use policy.
  The README also links the terms on authorized use and indemnification.
- The README says that WSLATL LLC operates VulnRadar, not only that it hosts it.

### Added

- A refused request's id is printed and is in the `--json` failure document.
- One notice on stderr when the server says the API version is deprecated.
- An `X-VulnRadar-Client` header naming the CLI and its version.

### Security

- `--out` refuses a symbolic link at the path instead of overwriting the file it
  points to, and does so before the scan starts. The update check's cache file
  gets the same protection.
- A `--report json` or `sarif` body that is not valid JSON is now defused like a
  text report when it goes to a log. Before, line breaks, `::` lines and escape
  sequences in it passed through.
- Text you typed (an option's value, the command, `--out`, `--api-base`) is
  printed without line breaks and control characters, so a value built from an
  untrusted CI variable cannot write a runner command line.
- A server can no longer make the CLI read without end. A start reply or an
  error body is read up to 1 MB and a status or report up to 64 MB, counted
  after gzip is unpacked; past that the run fails with a message that says so
  (an error body is just cut). Redaction of an error text now works on its
  first few KB, not the whole body.
- An `--api-base` under `.localhost` is connected to `127.0.0.1` by the CLI,
  with the name kept in the `Host` header, instead of being looked up. A
  spoofed DNS answer could otherwise have sent the key in plain text to another
  host, because plain http is allowed for these names.

## 0.3.0 - 2026-11-29

The first release from this repository, and the first on npm since 0.1.1. This
release fixes several ways a secret or text from a scanned site could reach a
job log; see Security below. There is no 0.2.0 on npm: the
`vulnradar-cli-v0.2.0.tgz` attached to the vulnradar.dev releases v3.9.0 to
v3.9.2 is an older build without much of what is listed here.

Exit code `3` for a bot challenge or an unreachable page needs a server that
reports them. vulnradar.dev 3.9 does not.

### Changed

- **Exit codes.** `1` now means only that a threshold was exceeded. `2` means
  the scan could not run. `3` means the scan ran but did not check the target (a
  bot challenge, or the page could not be fetched). `130` and `143` mean the run
  was interrupted.
- **Node 22.12.0 or newer** is required.
- With `--json` or a report on stdout, progress and summary lines go to stderr.
  A failed `--json` run prints a failure document.
- The gate counts the scan's findings and leaves out the ones marked a false
  positive. `--include-suppressed` counts them.
- A completed scan with no summary, or with a summary count that is not a whole
  number, exits `2` instead of counting as zero findings.
- A plain `http://` `--api-base` to another host is refused unless
  `--allow-insecure` is passed.
- Negative `--max-critical` and `--max-high`, a zero `--timeout`, and a flag
  used as another flag's value are refused.

### Added

- `--report` and `--out` download a report (JSON, SARIF, Markdown, compliance,
  CSV or PDF), with `--apply-triage`.
- `--scanners`, `--public`, `--private` and `--team-id`.
- `--allow-incomplete` and `--fail-on-incomplete`.
- `--cancel-on-timeout`. Interrupting a run cancels its scan.
- A rate-limited or busy-slot start is waited out and retried.
- `--version`, and a `User-Agent` on every request.
- `--help` and the README link the Terms, Privacy Policy and Acceptable Use
  Policy, and the README says what the CLI sends.
- At a terminal, a notice when npm has a newer version. It is off in CI, with
  `--json`, and with `VULNRADAR_NO_UPDATE_CHECK` or `NO_UPDATE_NOTIFIER`.

### Fixed

- A request that was accepted and never answered no longer hangs past
  `--timeout`.
- One failed status poll no longer fails a scan that is still running.
- An HTML error page is reported as one.

### Security

- A username, password, query or fragment in a scan address is no longer
  printed.
- The API key is no longer repeated in error messages.
- Text from the server cannot add lines to a job log.
- Reports, `--json` and messages printed to a terminal or a CI log can no
  longer carry terminal escapes or runner commands from the scanned site.
- A plain `http://` API base on this machine is refused when the environment
  would send those requests through a proxy.
- A scan id from a reply cannot redirect a request, and the API key, to another
  path.

### Moved

- The CLI now lives in
  [VulnRadar/vulnradar-cli](https://github.com/VulnRadar/vulnradar-cli) and is
  published from there with npm provenance.
