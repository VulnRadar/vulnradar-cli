# vulnradar (CLI)

Run a [VulnRadar](https://vulnradar.dev) scan from your shell or any CI and fail
the build when findings cross a severity threshold. Same flow as the GitHub
Action and the GitLab CI template, no dependencies (Node 22.12 or newer, the
first Node 22 release where the JSON import it reads its own version with is
stable; Node 18 reached end of life in April 2025 and is not tested anywhere).

Copyright (C) 2026-2027 the VulnRadar authors. Licensed under the GNU General Public
License v3.0 only. The VulnRadar name and logo are not covered by this licence.

**Scan only sites you own or are authorized to test.** You are responsible for
what you scan: see
[scanning responsibility](https://vulnradar.dev/legal/acceptable-use#scanning-responsibility).
Scans on [vulnradar.dev](https://vulnradar.dev) are covered by its
[Terms](https://vulnradar.dev/legal/terms) (in particular
[authorized use only](https://vulnradar.dev/legal/terms#authorized-use-only) and
[indemnification](https://vulnradar.dev/legal/terms#indemnification)),
[Privacy Policy](https://vulnradar.dev/legal/privacy) and
[Acceptable Use Policy](https://vulnradar.dev/legal/acceptable-use). A
self-hosted server has its operator's own rules.

## Install

```
npx vulnradar scan https://your-staging-url.com --max-high 0
```

`npx` needs no install at all, which is usually what you want in CI. For a
permanent command on your PATH:

```
npm i -g vulnradar
vulnradar scan https://your-staging-url.com --max-high 0
```

Pass your token with `--api-key` or the `VULNRADAR_TOKEN` environment
variable. Prefer the variable in CI so the key never lands in shell history or
a log. Create one under Profile > Developer > API Keys.

### From source

Only needed to work on the CLI itself, or to run an unreleased change:

```
git clone https://github.com/VulnRadar/vulnradar-cli.git
cd vulnradar-cli
npm install -g .          # or: npm link, for a live-linked dev copy
```

Or run the entrypoint directly, with no install:

```
VULNRADAR_TOKEN=your-token node vulnradar.mjs scan https://your-staging-url.com
```

## Options

```
vulnradar scan <url> [options]

  --api-key <key>        API token (or set VULNRADAR_TOKEN). Create one under
                         Profile > Developer > API Keys.
  --api-base <url>       API base URL. Override for a self-hosted deployment,
                         or set VULNRADAR_API_BASE (the flag wins).
                         Default: https://vulnradar.dev/api/v4
  --allow-insecure       Allow a plain http:// --api-base to a host that is not
                         this machine. The key is sent unencrypted, so without
                         this flag the CLI refuses. localhost is always fine.
  --crawl                Crawl and scan the pages your plan allows instead of
                         one URL (the cap depends on your plan, see
                         https://vulnradar.dev/docs/cli; a self-hosted
                         deployment with billing off is uncapped).
  --max-critical <n>     Fail if criticals exceed this, 0 or more. Default: 0
  --max-high <n>         Fail if highs exceed this, 0 or more. Default: 0
  --max-medium <n>       Fail if mediums exceed this; -1 disables. Default: -1
  --include-suppressed   Count findings you marked a false positive, in the
                         thresholds and in a --report. Default: off, matching
                         the dashboard. Without it the CLI prints how many it
                         left out.
  --allow-incomplete     Do not exit 3 when the scan was blocked by a bot
                         challenge or could not fetch the page. What was not
                         checked is still printed.
  --fail-on-incomplete   Exit 3 when any area was not checked, not only those
                         two.
  --timeout <seconds>    Give up waiting for the scan. Default: 300, or 900
                         with --crawl, which matches the larger budget the
                         server gives a crawl.
  --cancel-on-timeout    Cancel the scan on the server when the timeout runs
                         out. Default: leave it running.
  --poll-interval <s>    Seconds between status polls. Default: 5
  --scanners <list>      Comma-separated categories to run, e.g.
                         headers,ssl,content. Default: the server's standard set.
  --public | --private   List the scan in the public directory, or keep it out.
                         Omitted, your account's default applies.
  --team-id <id>         Share the scan with a team you manage. Repeat for several.
  --report <format>      Download a report once the scan finishes: json, sarif,
                         md, markdown, compliance, csv, pdf. Printed to stdout
                         unless --out is given.
  --out <path>           Write the --report file here. Required for pdf, which
                         is binary, and with --json, which owns stdout.
  --apply-triage         In the report, mark accepted-risk and won't-fix
                         findings as suppressed. GitHub reads SARIF
                         suppressions as "dismissed". Default: off.
  --json                 Print the raw completed result as JSON. A failure
                         prints a failure document instead (see below).
  -v, --version          Print the CLI version.
  -h, --help             Show help.
```

Every API request carries `User-Agent: vulnradar-cli/<version>` and
`X-VulnRadar-Client: cli/<version>`.

The API key is left out of errors and of what the server says back. An error
about a mistyped argument does not repeat a long word, in case it is a key, and
an unknown flag written as `--name=value` is reported by its name only.

### Addresses in the log

A target is sent as you type it, but printed without its username, password,
query or fragment: in progress lines, in errors, in what the server says back,
and where the `--json` result repeats it. Where the address cannot be read for
certain, only its scheme is shown. A downloaded `--report` is the server's file
and its addresses are not redacted, so without `--out` they are printed as the
server wrote them. Your CI system may also print the command line itself: keep secrets
in a masked variable.

### New versions

At a terminal, `vulnradar scan` tells you when npm has a newer version. It asks
`registry.npmjs.org` for the latest version number at most once a day, waits no
more than 1.5 seconds, sends nothing about you or the scan, and installs
nothing. The answer is kept in `vulnradar/update.json` in your cache folder
(`XDG_CACHE_HOME`, `LOCALAPPDATA` on Windows, otherwise `~/.cache`; without a
folder to keep it in, nothing is checked).

It never runs with `--json`, when stderr is not a terminal, or under CI (`CI`,
`GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `TEAMCITY_VERSION`,
`CODEBUILD_BUILD_ID`, `TF_BUILD` or `JENKINS_URL` set). Turn it off with
`VULNRADAR_NO_UPDATE_CHECK=1` or `NO_UPDATE_NOTIFIER=1`.

### Rate limits

The CLI speaks API v4 and needs a VulnRadar server on 4.0 or later. For a
self-hosted deployment still on 3.9, stay on CLI 0.3.0 or pass `--api-base`
ending in `/api/v3`; this release still reads v3 replies. vulnradar.dev serves
v3 for six months after 4.0, and v3 may pause briefly near the end. If a reply
says its API version is deprecated, one notice goes to stderr with the date it
stops working, when the reply gives one. A refused request's id is printed as
`(request <id>)`; quote it when asking for support.

A 429 when starting a scan is one of three things:

- **Another scan is already running** on the account (the code
  `CONCURRENT_SCAN_LIMIT`). The CLI waits for the slot: the server's
  `Retry-After` if it sends one, otherwise 5, 10, then 20 seconds, for at most
  120 seconds in total. That wait is not taken out of `--timeout`.
- **Your daily scan quota or your key's request budget is spent**
  (`DAILY_LIMIT`, `API_QUOTA_EXCEEDED`). The wait is hours, so the CLI does not
  retry it. It says so and exits `2`.
- **Any other rate limit** is retried after its `Retry-After`, up to three
  times, if that fits in what is left of `--timeout`.

### Stopping a run

If the run is interrupted with `SIGINT` (Ctrl-C) or `SIGTERM` (a CI runner
cancelling the job), the CLI asks the server to cancel the scan it started,
waiting at most three seconds, and exits `130` or `143`. Otherwise the scan
would keep running and hold your only scan slot, and the re-run would be
refused until it finished. A scan that has not been created yet cannot be
cancelled. Once the `Started scan <id>` line is printed, a signal cancels that
scan, so a wrapper can wait for the line and then stop the run.

When `--timeout` runs out the scan is left running by default, because it will
finish and appear in your history. `--cancel-on-timeout` cancels it instead.

### Reports

`--report` pulls the same files the web app exports, straight from the API, so
a pipeline can keep the artifact it needs without a second request and a second
copy of the token:

```
vulnradar scan https://staging.example.com --report sarif --out results.sarif
```

The download happens before the thresholds are judged, so a run that exits `1`
still leaves the file for the step that uploads it:

```yaml
- name: VulnRadar scan
  env:
    VULNRADAR_TOKEN: ${{ secrets.VULNRADAR_TOKEN }}
  run: vulnradar scan https://staging.example.com --report sarif --out results.sarif
- name: Upload to code scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results.sarif
```

`compliance` is the compliance crosswalk in Markdown (PCI DSS, SOC 2, ISO
27001, OWASP ASVS, HIPAA and GDPR), `pdf` needs `--out` because it is binary,
and `json` here is the report document (triage applied), which is not the same
thing as `--json`, the raw scan result.

A report quotes the scanned site. A text report (`md`, `markdown`,
`compliance`, `csv`) printed to a terminal or a CI log has control and
invisible characters removed and the markers a runner reads as commands broken
with a backslash. `json` and `sarif` get the same protection as `\u` escapes,
which parse to the same values, as does `--json`. With `--out`, or redirected to
a file, a report is exactly what the server sent.

With no `--out` the report is the only thing on stdout: the progress lines go
to stderr, so `vulnradar scan $URL --report sarif > results.sarif` is a valid
file. `--out` creates the folder it points into before the scan starts. The
report is written to the path you give and nowhere else: a file name suggested
by the server's reply is ignored. A symbolic link at that path is refused, so a
cloned repository cannot make the CLI overwrite a file outside it. A link in a
folder on the way is followed, because a path you give may go through one.

The CLI reads a reply up to a limit, counted after gzip is unpacked: 1 MB for
the start of a scan and for an error, 64 MB for a status and for a report. A
larger one fails the run with a message that says so, so a server cannot make a
job run out of memory.

### What the gate counts

The thresholds judge the scan's findings, leaving out the ones you marked a
false positive: the dashboard and every report hide them, so a run that failed
on one would fail with nothing visible to fix. The CLI prints how many it left
out (`N suppressed by false-positive verdicts`). `--include-suppressed` counts
them. Accepted-risk and won't-fix findings are always counted; `--apply-triage`
only changes how they appear in a report.

A completed scan whose result has no `summary` object is an error (exit `2`),
not zero findings. A result with no findings list is judged on the summary's
counts instead, and a count there that is not a whole number of fewer than ten
digits (a fraction, a negative number, a quoted string) is an error (exit `2`)
too, as it is in the GitHub Action and the GitLab CI template. A missing or
null count reads as 0.

### Scans that did not check the target

A scan can finish without ever reading the site: it showed the scanner a bot
challenge, or the page could not be fetched (a bad certificate, an unreachable
host, a redirect to another host). It then has no findings, and a gate that
passed it would pass a site nobody looked at. So the CLI always prints what was
not checked, to stderr:

```
Not checked: The page itself: the scanner could not fetch it, so only the checks that never read a page ran
Page unreachable: <the reason>
```

and exits `3` when it was a bot challenge or an unreachable page. A failed
threshold (`1`) wins over `3`. `--allow-incomplete` accepts the partial scan
and keeps the printed notice. `--fail-on-incomplete` also exits `3` when any
other area was skipped (DNS, TLS, a crawl that ran out of time).

The server has to report this. A server on 3.9 does not report a bot challenge
or an unreachable page, so against it neither one makes the CLI exit `3`.

### Exit codes

| Code  | Meaning                                                                                                                                  |
| ----- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `0`   | Every finding count is at or under its threshold.                                                                                        |
| `1`   | The scan ran and a threshold was exceeded. This is a real result, and it wins over `3`.                                                  |
| `2`   | The scan could not run: bad arguments, no/invalid API key, network failure, an API error, a failed scan, or a scan that never completed. |
| `3`   | The scan ran but did not check the target: a bot challenge, or the page could not be fetched. See above for the flags.                   |
| `130` | Interrupted by `SIGINT`. A scan that was already started is cancelled.                                                                   |
| `143` | Interrupted by `SIGTERM`. A scan that was already started is cancelled.                                                                  |

A pipeline that tests for any non-zero exit is unaffected by how many codes
there are. One that retries on "VulnRadar was briefly unreachable" should retry
on `2` only: `1` is a finding and `3` is a site that blocks the scanner, and
neither gets better by running again.

A report download that fails on the way or with a server error is tried twice
more. A report that cannot be fetched or written fails the run with `2`, but never
hides a failed gate: that still exits `1`. An incomplete scan (`3`) outranks a
failed report.

### `--json`

`--json` makes stdout one JSON document and nothing else; progress goes to
stderr. A scan that completes prints the raw result, which has no `ok` key: the
exit code is the success signal, not a field. Any failure that stops the run
prints this instead, and exits `2` (`130` or `143` when interrupted):

```json
{
  "ok": false,
  "error": "Scan failed: Could not reach the target. [target_unreachable]",
  "scanId": "0123456789abcdef0123456789abcdef",
  "failureKind": "target_unreachable"
}
```

Only `ok` and `error` are always there. `scanId` is present once a scan has
started. `failureKind` says why a scan that started then failed, and the
message ends with it in brackets. When a request is refused instead, `status`
is its HTTP status, `statusCode` the API's own code from the body (for
example `CONCURRENT_SCAN_LIMIT`) and `requestId` the request's id.
`failureKind`, `statusCode` and `requestId` are present only when the API sends
them.

## What the CLI sends

To the API base (`vulnradar.dev` unless you change it), over HTTPS unless you
point it at this machine or pass `--allow-insecure`. An API base under
`.localhost` (such as `http://api.localhost:3000`) is this machine by
definition: the CLI connects it to `127.0.0.1` itself, keeping the name in the
`Host` header, and never asks DNS, so a spoofed answer cannot send your key
elsewhere. A server listening only on IPv6 is reached with `http://[::1]`.

- your API key, in the `Authorization` header of every request
- the URL to scan, exactly as you type it, including anything it carries
- the options you set: `--scanners`, `--public` or `--private` and `--team-id`
  in the request body; `--crawl` as a different address; and the report format,
  `--apply-triage` and `--include-suppressed` in the report request
- a `User-Agent` and an `X-VulnRadar-Client` header naming the CLI and its
  version, and a JSON content type

It then asks for the scan's status and downloads the report if you ask for one.
It asks the server to cancel the scan if the run is interrupted (`SIGINT` or
`SIGTERM`), or on a timeout only with `--cancel-on-timeout`. As with any
request, the server sees your IP address.

The only other request is the check for a [new version](#new-versions), to
`registry.npmjs.org`. The CLI has no telemetry and no analytics. On your machine
it writes the report you ask for and the small file that check uses, creating
their folders if needed.

## Example: GitHub Actions

```yaml
- run: npx vulnradar scan https://staging.example.com --max-critical 0 --max-high 0
  env:
    VULNRADAR_TOKEN: ${{ secrets.VULNRADAR_TOKEN }}
```

There is also a prebuilt action,
`VulnRadar/vulnradar.dev/.github/actions/scan-gate`, if you would rather pin an
action than a package version. See
[CI/CD gating](https://vulnradar.dev/docs/ci).

## Example: GitLab CI

Add `VULNRADAR_TOKEN` as a masked CI/CD variable, then:

```yaml
vulnradar:
  image: node:22-alpine
  script:
    - npx --yes vulnradar scan https://staging.example.com --max-critical 0 --max-high 0
```

## Develop

```
npm test           # unit tests plus the spawned-CLI tests, with coverage
```

Bugs and pull requests are welcome at
[VulnRadar/vulnradar-cli](https://github.com/VulnRadar/vulnradar-cli); see
[CONTRIBUTING.md](https://github.com/VulnRadar/vulnradar-cli/blob/main/CONTRIBUTING.md)
for the layout and how to send a change. Changes are listed in the
[changelog](https://github.com/VulnRadar/vulnradar-cli/blob/main/CHANGELOG.md),
and the release steps in
[RELEASING.md](https://github.com/VulnRadar/vulnradar-cli/blob/main/RELEASING.md).

## Security

Please report vulnerabilities privately, as the
[security policy](https://github.com/VulnRadar/vulnradar-cli/blob/main/SECURITY.md)
describes, not in a public issue.

## License

Free software under the GNU General Public License, version 3 only
([GPL-3.0-only](https://github.com/VulnRadar/vulnradar-cli/blob/main/LICENSE)).
It comes with no warranty.

VulnRadar, operated by WSLATL LLC (a Missouri limited liability company, doing business as VulnRadar).

Made by RejectModders.
