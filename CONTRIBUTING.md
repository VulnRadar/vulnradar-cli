# Contributing

Bug reports and pull requests are welcome. Report security problems privately,
as [SECURITY.md](SECURITY.md) describes.

## Setup

You need Node 22.12 or newer. There is nothing to install and nothing to build:
the package has no dependencies, and it stays that way.

```
git clone https://github.com/VulnRadar/vulnradar-cli.git
cd vulnradar-cli
npm test
node vulnradar.mjs --help
```

The tests start their own stand-in server on `127.0.0.1`. They never need a real
API key or a real server. To try a change against a deployment, set
`VULNRADAR_TOKEN` and `VULNRADAR_API_BASE` in your shell, not in a file.

## How it works

| File                 | What it holds                                                                                          |
| -------------------- | ------------------------------------------------------------------------------------------------------ |
| `vulnradar.mjs`      | The program: requests, the poll loop, signals, the report, printing and the exit code.                 |
| `lib.mjs`            | Pure helpers, tested without a process: argument parsing, the gate, retries, redaction, the help text. |
| `notice.mjs`         | The notice that npm has a newer version. The only file that reads or writes a cache.                   |
| `write.mjs`          | Writes a file without following a symbolic link: the `--out` report and the cache.                     |
| `loopback.mjs`       | Makes requests to a `*.localhost` API base without asking DNS.                                        |
| `vulnradar.test.mjs` | Unit tests, and tests that run the real program against the stand-in server.                           |
| `package.test.mjs`   | Checks on what ships: the file list, no dependencies, and what the workflows must keep doing.          |

One run goes like this:

1. Parse the arguments and refuse anything wrong before a scan is charged.
2. `POST <api-base>/scan` (or `/scan/crawl`) to start it, waiting out a busy
   scan slot or a short rate limit.
3. Poll `GET <api-base>/scan/status/<id>` until it completes. A signal or, with
   `--cancel-on-timeout`, the timeout cancels the scan with a `DELETE`.
4. Say what was not checked, then download the report if one was asked for.
5. Judge the counts against the thresholds and exit with a code from the
   [README](README.md#exit-codes).

Things that are easy to break:

- **Exit codes are the interface.** Pipelines act on them. Changing what one
  means is a breaking change.
- **Anything printed that holds typed or server text goes through the
  redaction** (`say`, `fail`, or `hide`), so the API key and the secrets in a
  target stay out of logs. Server text also goes through `logSafe`.
- **With `--json`, stdout is one JSON document** and nothing else.
- **Shared with the website.** `INCOMPLETE_LABELS` and `REPORT_FORMATS` in
  `lib.mjs` copy lists in
  [VulnRadar/vulnradar.dev](https://github.com/VulnRadar/vulnradar.dev); a
  weekly workflow runs `scripts/app-contract.mjs` to compare them. The GitHub
  Action and GitLab template there implement the same gate, so a change to what
  counts or what fails belongs in all three.
- **Published files** are listed in `files` in `package.json`. A new module has
  to be added there.

## Pull requests

- Branch from `main` and write the failing test first.
- Name the pull request like a commit: `fix: ...`, `feat: ...`, `docs: ...`.
- Add what a user would notice to **Unreleased** in
  [CHANGELOG.md](CHANGELOG.md).
- Update the README when a flag or a behavior changes; a test checks that every
  flag name appears in it.
- CI has to pass on Linux, Windows and macOS.

Releases are described in [RELEASING.md](RELEASING.md).
