import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFile, spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  closeSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { gzipSync } from "node:zlib";
import path from "node:path";
import { QUIET } from "./notice.mjs";
import { writeFileNoFollow } from "./write.mjs";
import { apiFetch, isLocalhostName } from "./loopback.mjs";
import {
  parseArgs,
  evaluateGate,
  buildScanBody,
  retryAfterSeconds,
  reportRequestUrl,
  gateCounts,
  hasSummary,
  incompleteOutcome,
  describeNotChecked,
  describeProgress,
  logSafe,
  oneLine,
  classifyRateLimit,
  createRetryPlan,
  cancelScan,
  isScanIdSegment,
  insecureApiBase,
  displayUrl,
  redactUrls,
  redactArguments,
  redactKeys,
  defuseReport,
  safeJson,
  proxiedLoopback,
  missingV4Hint,
  requestIdOf,
  typedWord,
  redactEchoes,
  BLOCKING_INCOMPLETE,
  INCOMPLETE_LABELS,
  SLOT_BACKOFF_SECONDS,
  SLOT_WAIT_CAP_SECONDS,
  REPORT_FORMATS,
  DEFAULTS,
  EXIT,
} from "./lib.mjs";

const CLI = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "vulnradar.mjs",
);

/**
 * Run the real CLI executable against a throwaway HTTP server standing in for
 * the API. The gate logic has unit tests below, but everything between argv
 * and the exit code -- the missing-key guard, the non-200 handling, the poll
 * loop, the JSON versus human output -- only exists in vulnradar.mjs and was
 * covered by nothing. Spawning is the only way to observe process.exit.
 */
function runCli(args, { routes = {}, env = {}, basePath = "" } = {}) {
  return new Promise((resolve, reject) => {
    // Every request the CLI made, so a test can assert what was sent and not
    // only how the CLI reacted to the reply.
    const requests = [];
    const hits = new Map();
    const server = createServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => (raw += chunk));
      req.on("end", () => {
        requests.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: raw ? JSON.parse(raw) : undefined,
        });
        const route = Object.keys(routes).find((k) => req.url.startsWith(k));
        if (!route) {
          res.writeHead(404).end("{}");
          return;
        }
        const entry = routes[route];
        // A route may be a list of replies, served in order with the last one
        // repeated, to script a 429 followed by success.
        let reply = entry;
        if (Array.isArray(entry)) {
          const n = hits.get(route) ?? 0;
          hits.set(route, n + 1);
          reply = entry[Math.min(n, entry.length - 1)];
        }
        const { status = 200, body = {}, headers: extra = {} } = reply;
        res.writeHead(status, { "Content-Type": "application/json", ...extra });
        res.end(typeof body === "string" ? body : JSON.stringify(body));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      // Start from a copy of the ambient environment minus the token, so a
      // VULNRADAR_TOKEN set on the developer's machine cannot make the
      // missing-key test pass for the wrong reason.
      const childEnv = { ...process.env };
      delete childEnv.VULNRADAR_TOKEN;
      delete childEnv.VULNRADAR_API_BASE;
      execFile(
        process.execPath,
        [CLI, ...args, "--api-base", `http://127.0.0.1:${port}${basePath}`],
        { env: { ...childEnv, ...env } },
        (err, stdout, stderr) => {
          server.close();
          if (err && typeof err.code !== "number") return reject(err);
          resolve({ code: err ? err.code : 0, stdout, stderr, requests });
        },
      );
    });
  });
}

const completed = (summary) => ({
  status: "completed",
  result: { summary },
});

test("parseArgs: defaults + command + url", () => {
  const o = parseArgs(["scan", "https://example.com"]);
  assert.equal(o.command, "scan");
  assert.equal(o.url, "https://example.com");
  assert.equal(o.crawl, false);
  assert.equal(o.maxCritical, DEFAULTS.maxCritical);
  assert.equal(o.maxMedium, -1);
  assert.equal(o.error, undefined);
});

test("parseArgs: flags", () => {
  const o = parseArgs([
    "scan",
    "https://x.com",
    "--crawl",
    "--max-high",
    "3",
    "--api-base",
    "https://self.host/api/v3",
    "--json",
  ]);
  assert.equal(o.crawl, true);
  assert.equal(o.maxHigh, 3);
  assert.equal(o.apiBase, "https://self.host/api/v3");
  assert.equal(o.json, true);
});

test("parseArgs: --api-key beats VULNRADAR_TOKEN, and env is the fallback", () => {
  process.env.VULNRADAR_TOKEN = "env-token";
  assert.equal(parseArgs(["scan", "u"]).apiKey, "env-token");
  assert.equal(
    parseArgs(["scan", "u", "--api-key", "flag-token"]).apiKey,
    "flag-token",
  );
  delete process.env.VULNRADAR_TOKEN;
});

test("parseArgs: --api-base beats VULNRADAR_API_BASE, and env beats the default", () => {
  process.env.VULNRADAR_API_BASE = "https://env.example/api/v3";
  assert.equal(parseArgs(["scan", "u"]).apiBase, "https://env.example/api/v3");
  assert.equal(
    parseArgs(["scan", "u", "--api-base", "https://flag.example/api/v3"])
      .apiBase,
    "https://flag.example/api/v3",
  );
  delete process.env.VULNRADAR_API_BASE;
  assert.equal(parseArgs(["scan", "u"]).apiBase, DEFAULTS.apiBase);
});

test("parseArgs: --crawl raises the default timeout to the crawl budget", () => {
  // The whole point of the crawl default: a crawl runs under a much larger
  // server-side budget, and the CLI used to give up at 300s and report a
  // timeout for a scan that was still running fine.
  assert.equal(parseArgs(["scan", "u"]).timeout, DEFAULTS.timeout);
  assert.equal(parseArgs(["scan", "u", "--crawl"]).timeout, 900);
});

test("parseArgs: an explicit --timeout wins over the crawl default, in either flag order", () => {
  assert.equal(
    parseArgs(["scan", "u", "--crawl", "--timeout", "60"]).timeout,
    60,
  );
  assert.equal(
    parseArgs(["scan", "u", "--timeout", "60", "--crawl"]).timeout,
    60,
  );
});

test("parseArgs: a non-numeric --timeout does not count as explicit", () => {
  // takeNumber rejects it, so the crawl default must still apply rather
  // than the run silently keeping 300 because a flag was "seen".
  const o = parseArgs(["scan", "u", "--crawl", "--timeout", "soon"]);
  assert.match(o.error, /number/);
  assert.equal(o.timeout, 900);
});

test("parseArgs: a non-numeric threshold is an error", () => {
  const o = parseArgs(["scan", "u", "--max-critical", "lots"]);
  assert.match(o.error, /number/);
});

test("parseArgs: unknown flag is an error", () => {
  assert.match(parseArgs(["scan", "u", "--nope"]).error, /Unknown flag/);
});

test("evaluateGate: passes when under thresholds", () => {
  const g = evaluateGate(
    { critical: 0, high: 0, medium: 5 },
    { maxCritical: 0, maxHigh: 0, maxMedium: -1 },
  );
  assert.equal(g.failed, false);
  assert.equal(g.reasons.length, 0);
});

test("evaluateGate: critical/high always gate", () => {
  const g = evaluateGate(
    { critical: 1, high: 2 },
    { maxCritical: 0, maxHigh: 0, maxMedium: -1 },
  );
  assert.equal(g.failed, true);
  assert.equal(g.reasons.length, 2);
});

test("evaluateGate: medium only gates when maxMedium >= 0", () => {
  const disabled = evaluateGate(
    { medium: 9 },
    { maxCritical: 0, maxHigh: 0, maxMedium: -1 },
  );
  assert.equal(disabled.failed, false);

  const enabled = evaluateGate(
    { medium: 9 },
    { maxCritical: 0, maxHigh: 0, maxMedium: 2 },
  );
  assert.equal(enabled.failed, true);
});

test("evaluateGate: reasons name the count and the threshold", () => {
  const { reasons } = evaluateGate(
    { critical: 3 },
    { maxCritical: 1, maxHigh: 0, maxMedium: -1 },
  );
  assert.deepEqual(reasons, ["3 critical finding(s) exceed the max of 1"]);
});

test("cli: exits 0 and prints the summary when findings are under the thresholds", async () => {
  const { code, stdout } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
    ],
    {
      routes: {
        "/scan/status/": {
          body: completed({
            critical: 0,
            high: 0,
            medium: 4,
            low: 1,
            total: 5,
          }),
        },
        "/scan": { body: { scanId: "abc123" } },
      },
    },
  );
  assert.equal(code, 0);
  assert.match(stdout, /Started scan abc123/);
  assert.match(stdout, /critical=0 high=0 medium=4 low=1 total=5/);
});

test("cli: exits EXIT.GATE_FAILED and names every breached threshold", async () => {
  const { code, stderr } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
      "--max-medium",
      "1",
    ],
    {
      routes: {
        "/scan/status/": {
          body: completed({ critical: 2, high: 1, medium: 9 }),
        },
        "/scan": { body: { scanId: "s1" } },
      },
    },
  );
  assert.equal(code, EXIT.GATE_FAILED);
  assert.match(stderr, /2 critical finding\(s\) exceed the max of 0/);
  assert.match(stderr, /1 high finding\(s\) exceed the max of 0/);
  assert.match(stderr, /9 medium finding\(s\) exceed the max of 1/);
});

test("cli: --json prints the raw result and it parses", async () => {
  const { code, stdout } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
      "--json",
    ],
    {
      routes: {
        "/scan/status/": {
          body: completed({ critical: 0, high: 0, total: 0 }),
        },
        "/scan": { body: { scanId: "s2" } },
      },
    },
  );
  assert.equal(code, 0);
  // Parsed WHOLE, not carved out by index. This used to be
  // `stdout.slice(stdout.indexOf("{"), ...)` because the progress and summary
  // lines were printed to stdout around the document, which meant the CLI's
  // only machine-readable mode could not be piped into jq. That workaround
  // living here was the evidence, and it stays gone: --json means stdout is
  // the JSON and nothing else.
  assert.deepEqual(JSON.parse(stdout).summary, {
    critical: 0,
    high: 0,
    total: 0,
  });
});

test("cli: a non-200 from the create call is reported with its status and body", async () => {
  const { code, stderr } = await runCli(
    ["scan", "https://target.example", "--api-key", "bad"],
    {
      routes: { "/scan": { status: 401, body: { error: "Invalid API key" } } },
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Failed to start scan \(HTTP 401\)/);
  assert.match(stderr, /Invalid API key/);
});

test("cli: a create response with no scan id is an error, not a hang", async () => {
  const { code, stderr } = await runCli(
    ["scan", "https://target.example", "--api-key", "k"],
    { routes: { "/scan": { body: { status: "queued" } } } },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /No scan id in the response/);
});

test("cli: a failed scan reports the server's reason", async () => {
  const { code, stderr } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
    ],
    {
      routes: {
        "/scan/status/": {
          body: { status: "failed", error: "DNS lookup failed" },
        },
        "/scan": { body: { scanId: "s3" } },
      },
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Scan failed: DNS lookup failed/);
});

test("cli: no API key exits EXIT.ERROR and points at both ways to supply one", async () => {
  const { code, stderr } = await runCli(["scan", "https://target.example"]);
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /--api-key/);
  assert.match(stderr, /VULNRADAR_TOKEN/);
});

test("cli: VULNRADAR_TOKEN is accepted in place of --api-key", async () => {
  const { code } = await runCli(
    ["scan", "https://target.example", "--poll-interval", "0"],
    {
      env: { VULNRADAR_TOKEN: "env-token" },
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": { body: { scanId: "s4" } },
      },
    },
  );
  assert.equal(code, 0);
});

test("cli: no URL exits EXIT.ERROR and prints usage", async () => {
  const { code, stderr } = await runCli(["scan", "--api-key", "k"]);
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /a URL to scan is required/);
  assert.match(stderr, /Usage:/);
});

test("cli: an unknown command is rejected by name", async () => {
  const { code, stderr } = await runCli([
    "scam",
    "https://target.example",
    "--api-key",
    "k",
  ]);
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Unknown command: scam/);
});

test("cli: --help exits 0 with usage on stdout", async () => {
  const { code, stdout } = await runCli(["--help"]);
  assert.equal(code, 0);
  assert.match(stdout, /Usage:\n {2}vulnradar scan <url>/);
});

// ── Flag values that used to be taken silently ──────────────────────────
//
// Every one of these produced a confusing failure somewhere downstream
// rather than an error at the point the flag was typed.

test("cli: a flag given as another flag's value is rejected, not swallowed", () => {
  // `--api-key --json` set apiKey to "--json" AND consumed --json, so the
  // request went out as `Authorization: Bearer --json` and came back 401
  // with nothing to connect the two.
  const opts = parseArgs(["scan", "https://x.example", "--api-key", "--json"]);
  assert.match(opts.error ?? "", /--api-key expects a value/);
});

test("cli: a trailing value-flag is rejected rather than reported as missing", () => {
  // This one told the user "no API key. Pass --api-key" immediately after
  // they had passed --api-key.
  const opts = parseArgs(["scan", "https://x.example", "--api-key"]);
  assert.match(opts.error ?? "", /--api-key expects a value/);
});

test("cli: a negative number is still a value, not a flag", () => {
  // --max-medium -1 is the documented way to disable the medium gate, so the
  // "starts with a dash means it is a flag" rule cannot be absolute.
  const opts = parseArgs(["scan", "https://x.example", "--max-medium", "-1"]);
  assert.equal(opts.error, undefined);
  assert.equal(opts.maxMedium, -1);
});

test("cli: --timeout 0 is refused", () => {
  // The wait loop is `while (Date.now() < deadline)`, so a zero timeout never
  // polls once and reports "Timed out after 0s" on a scan the server has
  // already started and will finish.
  for (const v of ["0", "-5"]) {
    const opts = parseArgs(["scan", "https://x.example", "--timeout", v]);
    assert.match(opts.error ?? "", /--timeout must be greater than 0/);
  }
});

test("cli: --poll-interval 0 is allowed, negative is not", () => {
  // Polling fast costs nothing but requests: GET /scan/status deliberately
  // does not charge quota. Negative is meaningless.
  assert.equal(
    parseArgs(["scan", "https://x.example", "--poll-interval", "0"]).error,
    undefined,
  );
  assert.match(
    parseArgs(["scan", "https://x.example", "--poll-interval", "-1"]).error ??
      "",
    /--poll-interval must be at least 0/,
  );
});

test("cli: the FIRST bad flag is the one reported", () => {
  // Errors used to be overwritten, so with two typos only the second was
  // named and fixing it revealed the first on the next run.
  const opts = parseArgs(["scan", "https://x.example", "--typo", "--alsobad"]);
  assert.match(opts.error ?? "", /--typo/);
});

test("cli: an unknown flag with no command reports the flag, not bare usage", async () => {
  const { code, stderr } = await runCli(["--typo"], { routes: {} });
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Unknown flag: --typo/);
});

/**
 * A server whose behaviour changes per request, which the routes map above
 * cannot express: every transient-failure case needs the second poll to
 * answer differently from the first.
 */
function runCliWithHandler(
  args,
  handler,
  { env = {}, preload = null, host = "127.0.0.1" } = {},
) {
  // A preload is module source run before the CLI, for a test that has to
  // control something the CLI reads from the runtime (a timer, the clock).
  const dir = preload
    ? mkdtempSync(path.join(tmpdir(), "vulnradar-cli-preload-"))
    : null;
  const nodeArgs = [];
  if (dir) {
    const file = path.join(dir, "preload.mjs");
    writeFileSync(file, preload);
    nodeArgs.push("--import", pathToFileURL(file).href);
  }
  return new Promise((resolve, reject) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      const childEnv = { ...process.env };
      delete childEnv.VULNRADAR_TOKEN;
      delete childEnv.VULNRADAR_API_BASE;
      execFile(
        process.execPath,
        [...nodeArgs, CLI, ...args, "--api-base", `http://${host}:${port}`],
        { env: { ...childEnv, ...env } },
        (err, stdout, stderr) => {
          server.close();
          if (dir) rmSync(dir, { recursive: true, force: true });
          if (err && typeof err.code !== "number") return reject(err);
          resolve({ code: err ? err.code : 0, stdout, stderr });
        },
      );
    });
  });
}

test("--timeout actually bounds a connection that is accepted and never answered", async () => {
  // Neither request carried an AbortSignal, so --timeout only decided how
  // often the loop re-read the clock. A server that accepts the socket and
  // never writes was never interrupted: the process sat there until the CI
  // runner's own timeout killed the whole job, and --timeout was silently
  // meaningless for the one failure it most needs to cover.
  const started = Date.now();
  const { code, stderr } = await runCliWithHandler(
    ["scan", "https://target.example", "--api-key", "k", "--timeout", "3"],
    () => {
      /* accept, and never respond */
    },
  );
  const elapsed = Date.now() - started;
  assert.equal(code, EXIT.ERROR);
  // Generous, but far below the "forever" this replaces.
  assert.ok(elapsed < 30_000, `took ${elapsed}ms, should give up near 3s`);
  assert.match(stderr, /timed out|Timed out/i);
});

test("one transient poll failure does not fail a scan that then succeeds", async () => {
  // A default scan polls roughly sixty times and a crawl closer to two
  // hundred, so a single 502 from a proxy used to fail the build while the
  // scan completed and landed in the user's history.
  let polls = 0;
  const { code, stdout } = await runCliWithHandler(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--json",
      "--poll-interval",
      "0",
    ],
    (req, res) => {
      if (req.url.startsWith("/scan/status/")) {
        polls += 1;
        if (polls === 1) {
          res.writeHead(502, { "Content-Type": "text/html" });
          res.end("<html>502 Bad Gateway</html>");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: "completed",
            result: {
              summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
            },
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ scanId: "abc" }));
    },
  );
  assert.equal(code, 0, "a recovered poll must not fail the run");
  assert.ok(polls >= 2, "the failed poll should have been retried");
  assert.doesNotThrow(() => JSON.parse(stdout));
});

test("a 401 while polling is fatal rather than retried", async () => {
  // The opposite case: a wrong key or somebody else's scan will not fix
  // itself, and retrying it five times just delays the message.
  let polls = 0;
  const { code, stderr } = await runCliWithHandler(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
    ],
    (req, res) => {
      if (req.url.startsWith("/scan/status/")) {
        polls += 1;
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "nope" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ scanId: "abc" }));
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.equal(polls, 1, "an auth failure must not be retried");
  assert.match(stderr, /Not authorized/i);
});

test("--json writes a parseable document to stdout even when the run fails", async () => {
  // stdout was written on the success path only, so
  // `vulnradar scan $URL --json | jq '.summary.critical'` got empty stdin on
  // every failure. jq exits 0 on empty input, so without pipefail the shell
  // reported the pipeline as passing: the exit code, which is the whole
  // reason the CLI exists in CI, was discarded exactly when it mattered.
  const { code, stdout } = await runCli(
    ["scan", "https://target.example", "--api-key", "k", "--json"],
    { routes: { "/scan": { status: 500, body: { error: "boom" } } } },
  );
  assert.equal(code, EXIT.ERROR);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, false);
  assert.ok(parsed.error.length > 0);
});

test("an HTML error page is reported as one, not as a JSON parser message", async () => {
  // A captive portal or a WAF challenge is the likeliest real failure, and
  // it used to surface as `Unexpected token '<', "<!doctype "...`, with no
  // status, no URL and nothing to say the server had returned HTML.
  const { code, stderr } = await runCli(
    ["scan", "https://target.example", "--api-key", "k"],
    {
      routes: {
        "/scan": {
          status: 200,
          body: "<!doctype html><title>Checking</title>",
        },
      },
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /not JSON/i);
  assert.match(stderr, /doctype/i);
});

/**
 * The distinction the exit codes exist to make.
 *
 * Both of these used to exit 1, so a pipeline treating any non-zero exit as
 * "block the merge, we found a vulnerability" could not tell that apart from
 * "VulnRadar was briefly unreachable". Asserting them side by side is the
 * point: it is the difference between the two that matters, not either value
 * on its own.
 *
 * Note the route order. runCli matches with `startsWith`, so "/scan" would
 * also swallow "/scan/status/..." if it came first - the poll would be handed
 * the create response forever and the run would sit there until its timeout.
 */
test("a breached gate and a broken tool exit differently", async () => {
  const gate = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
    ],
    {
      routes: {
        "/scan/status/": {
          body: completed({ critical: 3, high: 0, total: 3 }),
        },
        "/scan": { body: { scanId: "s1" } },
      },
    },
  );

  const broken = await runCli(
    ["scan", "https://target.example", "--api-key", "k"],
    { routes: { "/scan": { status: 503, body: { error: "upstream down" } } } },
  );

  assert.equal(gate.code, EXIT.GATE_FAILED);
  assert.equal(broken.code, EXIT.ERROR);
  assert.notEqual(gate.code, broken.code);
});

test("--json writes a parseable document on an argument error, not only a scan error", async () => {
  // fail() was reached only from the scan paths, so an argument error wrote
  // nothing to stdout at all. `... --json | jq -e .ok` then got empty stdin,
  // and jq exits 0 on empty input, so the failed pipeline reported as a pass.
  const { code, stdout } = await runCli(["scan", "--json"], { routes: {} });

  assert.equal(code, EXIT.ERROR);
  const doc = JSON.parse(stdout.trim());
  assert.equal(doc.ok, false);
  assert.match(doc.error, /URL/i);
});

test("--help succeeds and writes usage to stdout", async () => {
  const { code, stdout } = await runCli(["--help"], { routes: {} });
  assert.equal(code, EXIT.OK);
  assert.match(stdout, /Usage:/);
});

test("parseArgs: --scanners, --public/--private and repeated --team-id", () => {
  const o = parseArgs([
    "scan",
    "u",
    "--scanners",
    "headers, ssl,,content",
    "--private",
    "--team-id",
    "7",
    "--team-id",
    "9",
    "--team-id",
    "7",
  ]);
  assert.equal(o.error, undefined);
  assert.deepEqual(o.scanners, ["headers", "ssl", "content"]);
  assert.equal(o.isPublic, false);
  assert.deepEqual(o.teamIds, [7, 9]);
});

test("parseArgs: --public with --private is an error, and team ids must be positive integers", () => {
  assert.match(
    parseArgs(["scan", "u", "--public", "--private"]).error,
    /cannot be used together/,
  );
  assert.match(
    parseArgs(["scan", "u", "--team-id", "1.5"]).error,
    /positive integer/,
  );
  assert.match(
    parseArgs(["scan", "u", "--scanners", ","]).error,
    /comma-separated/,
  );
  // Nothing leaks between calls through the shared DEFAULTS array.
  parseArgs(["scan", "u", "--team-id", "3"]);
  assert.deepEqual(parseArgs(["scan", "u"]).teamIds, []);
});

test("buildScanBody sends only what the caller set", () => {
  assert.deepEqual(buildScanBody(parseArgs(["scan", "https://x.com"])), {
    url: "https://x.com",
  });
  assert.deepEqual(
    buildScanBody(
      parseArgs([
        "scan",
        "https://x.com",
        "--scanners",
        "headers",
        "--public",
        "--team-id",
        "4",
      ]),
    ),
    {
      url: "https://x.com",
      scanners: ["headers"],
      isPublic: true,
      teamIds: [4],
    },
  );
});

test("retryAfterSeconds reads seconds and HTTP dates", () => {
  assert.equal(retryAfterSeconds("12"), 12);
  const now = Date.parse("2026-01-01T00:00:00Z");
  assert.equal(retryAfterSeconds("Thu, 01 Jan 2026 00:00:30 GMT", now), 30);
  assert.equal(retryAfterSeconds("soon"), null);
  assert.equal(retryAfterSeconds(null), null);
});

test("the CLI sends the chosen options and identifies itself", async () => {
  const { code, requests } = await runCli(
    [
      "scan",
      "https://x.com",
      "--api-key",
      "k",
      "--scanners",
      "headers,ssl",
      "--private",
      "--team-id",
      "12",
      "--poll-interval",
      "0",
    ],
    {
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": { body: { scanId: "s1" } },
      },
    },
  );
  assert.equal(code, EXIT.OK);
  const create = requests.find((r) => r.method === "POST");
  assert.deepEqual(create.body, {
    url: "https://x.com",
    scanners: ["headers", "ssl"],
    isPublic: false,
    teamIds: [12],
  });
  assert.match(create.headers["user-agent"], /^vulnradar-cli\/\d+\.\d+\.\d+$/);
});

test("the CLI waits out a 429 and then starts the scan", async () => {
  const { code, requests } = await runCli(
    ["scan", "https://x.com", "--api-key", "k", "--poll-interval", "0"],
    {
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": [
          {
            status: 429,
            body: { error: "slow down" },
            headers: { "Retry-After": "0" },
          },
          { body: { scanId: "s2" } },
        ],
      },
    },
  );
  assert.equal(code, EXIT.OK);
  assert.equal(requests.filter((r) => r.method === "POST").length, 2);
});

test("--version prints the package version", async () => {
  const { code, stdout } = await runCli(["--version"]);
  assert.equal(code, EXIT.OK);
  assert.match(stdout.trim(), /^\d+\.\d+\.\d+$/);
});

// --report: the CLI can pull the report formats the API has served since v3
// (SARIF for GitHub Code Scanning, Markdown, CSV, the compliance crosswalk,
// PDF). Until it could, a pipeline that wanted any of them had to curl the
// API itself with a second copy of the token.

test("parseArgs: --report and --out are read, and the triage flags are opt-in", () => {
  const o = parseArgs([
    "scan",
    "https://x.com",
    "--report",
    "SARIF",
    "--out",
    "report.sarif",
    "--apply-triage",
  ]);
  assert.equal(o.error, undefined);
  assert.equal(o.report, "sarif");
  assert.equal(o.out, "report.sarif");
  assert.equal(o.applyTriage, true);
  assert.equal(o.includeSuppressed, false);
});

test("parseArgs: an unknown --report format names the ones that exist", () => {
  const o = parseArgs(["scan", "https://x.com", "--report", "xlsx"]);
  assert.match(o.error, /sarif/);
  assert.match(o.error, /xlsx/);
});

test("parseArgs: a report flag without --report is refused, not ignored", () => {
  const triage = parseArgs(["scan", "https://x.com", "--apply-triage"]);
  assert.match(triage.error, /needs --report/);
  const withOut = parseArgs(["scan", "https://x.com", "--out", "f.json"]);
  assert.match(withOut.error, /needs --report/);
});

test("parseArgs: --include-suppressed stands alone, because it decides what the gate counts", () => {
  const o = parseArgs(["scan", "https://x.com", "--include-suppressed"]);
  assert.equal(o.error, undefined);
  assert.equal(o.includeSuppressed, true);
});

test("parseArgs: pdf and --json both require --out", () => {
  const pdf = parseArgs(["scan", "https://x.com", "--report", "pdf"]);
  assert.match(pdf.error, /needs --out/);
  assert.equal(
    parseArgs(["scan", "https://x.com", "--report", "pdf", "--out", "r.pdf"])
      .error,
    undefined,
  );

  const json = parseArgs(["scan", "https://x.com", "--report", "md", "--json"]);
  assert.match(json.error, /needs --out/);
  assert.equal(
    parseArgs([
      "scan",
      "https://x.com",
      "--report",
      "md",
      "--json",
      "--out",
      "r.md",
    ]).error,
    undefined,
  );
});

test("reportRequestUrl: sends only the triage flags that were asked for", () => {
  const plain = reportRequestUrl("https://api.example/api/v3", 7, {
    report: "sarif",
  });
  assert.equal(
    plain,
    "https://api.example/api/v3/history/7/report?format=sarif",
  );

  const triaged = reportRequestUrl("https://api.example/api/v3", 7, {
    report: "sarif",
    applyTriage: true,
    includeSuppressed: true,
  });
  assert.match(triaged, /applyTriage=true/);
  assert.match(triaged, /includeSuppressed=true/);
});

test("pdf is the only binary report format", () => {
  const binary = Object.entries(REPORT_FORMATS)
    .filter(([, meta]) => meta.binary)
    .map(([name]) => name);
  assert.deepEqual(binary, ["pdf"]);
});

test("cli: --report without --out prints the report to stdout", async () => {
  const { code, stdout, requests } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
      "--report",
      "sarif",
      "--apply-triage",
    ],
    {
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": { body: { scanId: "abc123" } },
        "/history/": { body: '{"runs":[]}' },
      },
    },
  );
  assert.equal(code, EXIT.OK);
  // The report and nothing else, with a trailing newline: progress lines went
  // into the same stream and made `> results.sarif` invalid.
  assert.equal(stdout, '{"runs":[]}\n');
  const report = requests.find((r) => r.url.startsWith("/history/"));
  assert.equal(
    report.url,
    "/history/abc123/report?format=sarif&applyTriage=true",
  );
  assert.equal(report.headers.authorization, "Bearer k");
});

test("cli: a failing gate still writes the --out file before it exits 1", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "report.md");
  try {
    const { code, stdout } = await runCli(
      [
        "scan",
        "https://target.example",
        "--api-key",
        "k",
        "--poll-interval",
        "0",
        "--report",
        "md",
        "--out",
        out,
      ],
      {
        routes: {
          "/scan/status/": {
            body: completed({ critical: 2, high: 0, total: 2 }),
          },
          "/scan": { body: { scanId: "abc123" } },
          "/history/": { body: "# Scan report" },
        },
      },
    );
    assert.equal(code, EXIT.GATE_FAILED);
    assert.equal(readFileSync(out, "utf8"), "# Scan report");
    assert.match(stdout, /Wrote the md report/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: a report the API refuses is an error, not a silent pass", async () => {
  const { code, stderr } = await runCli(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--poll-interval",
      "0",
      "--report",
      "pdf",
      "--out",
      path.join(tmpdir(), "vulnradar-should-not-exist.pdf"),
    ],
    {
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": { body: { scanId: "abc123" } },
        "/history/": {
          status: 403,
          body: { error: "PDF reports are disabled." },
        },
      },
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /HTTP 403/);
  assert.match(stderr, /PDF reports are disabled/);
});

// ── Shared fixtures for the gate-correctness tests below ────────────────

const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
const SCAN_ARGS = [
  "scan",
  "https://target.example",
  "--api-key",
  "k",
  "--poll-interval",
  "0",
];

/** A completed status body whose result carries `extra` beside its summary. */
const completedWith = (extra, summary = CLEAN) => ({
  status: "completed",
  result: { summary, ...extra },
});

/** Routes for a scan that starts and then reports `statusBody`, in the order runCli matches them. */
const routesFor = (statusBody, extra = {}) => ({
  "/scan/status/": { body: statusBody },
  "/scan": { body: { scanId: "s1" } },
  ...extra,
});

const finding = (severity, suppressed = false) => ({
  id: `${severity}-${suppressed ? "fp" : "open"}`,
  severity,
  ...(suppressed ? { suppressed: true } : {}),
});

const JSON_HEADERS = { "Content-Type": "application/json" };

// ── Incomplete scans: a pass that never looked at the page is not a pass ─

test("incompleteOutcome: only a bot challenge or an unreachable page blocks by default", () => {
  assert.deepEqual(BLOCKING_INCOMPLETE, ["bot-challenge", "page-unreachable"]);
  assert.equal(
    incompleteOutcome({ incomplete: ["bot-challenge"] }).blocking,
    true,
  );
  assert.equal(
    incompleteOutcome({ incomplete: ["dns", "page-unreachable"] }).blocking,
    true,
  );
  const benign = incompleteOutcome({ incomplete: ["dns", "crawl-time-limit"] });
  assert.equal(benign.blocking, false);
  assert.equal(benign.areas.length, 2);
  assert.equal(incompleteOutcome({}).blocking, false);
  assert.equal(incompleteOutcome({ incomplete: "dns" }).areas.length, 0);
});

test("incompleteOutcome: an entry that is not shaped like a slug is not an area", () => {
  // The Action and the template drop these in their shared jq program, because
  // a newline in one wrote an output line of the reply's choosing. Listing them
  // here would make --fail-on-incomplete exit 3 on a result they pass.
  const newline = String.fromCharCode(10);
  const outcome = incompleteOutcome({
    incomplete: [
      "dns",
      `a${newline}b`,
      `dns${newline}`,
      "UPPER",
      "x y",
      "",
      "tls",
    ],
  });
  assert.deepEqual(
    outcome.areas.map((a) => a.slug),
    ["dns", "tls"],
  );
  assert.equal(
    incompleteOutcome(
      { incomplete: [`a${newline}b`] },
      { failOnIncomplete: true },
    ).blocking,
    false,
  );
});

test("incompleteOutcome: --fail-on-incomplete widens it, --allow-incomplete opts out", () => {
  assert.equal(
    incompleteOutcome({ incomplete: ["dns"] }, { failOnIncomplete: true })
      .blocking,
    true,
  );
  assert.equal(
    incompleteOutcome(
      { incomplete: ["bot-challenge"] },
      { allowIncomplete: true },
    ).blocking,
    false,
  );
});

test("incompleteOutcome: an unknown slug is shown as itself, a known one in words", () => {
  const { areas } = incompleteOutcome({
    incomplete: ["dns", "brand-new-area", "dns"],
  });
  assert.deepEqual(areas, [
    { slug: "dns", label: INCOMPLETE_LABELS.dns },
    { slug: "brand-new-area", label: "brand-new-area" },
  ]);
});

test("describeNotChecked: lists the areas, the page message and the redirect host", () => {
  assert.deepEqual(describeNotChecked(incompleteOutcome({})), []);
  const lines = describeNotChecked(
    incompleteOutcome({
      incomplete: ["page-unreachable"],
      pageUnreachable: {
        code: "cross_host_redirect",
        message: "The site redirects elsewhere.",
        redirectHost: "app.example.com",
      },
    }),
  );
  assert.equal(lines.length, 3);
  assert.match(lines[0], /^Not checked: The page itself/);
  assert.equal(lines[1], "Page unreachable: The site redirects elsewhere.");
  assert.match(lines[2], /app\.example\.com$/);
});

test("cli: a scan that could not fetch the page exits EXIT.INCOMPLETE and says what was skipped", async () => {
  const { code, stderr } = await runCli(SCAN_ARGS, {
    routes: routesFor(
      completedWith({
        incomplete: ["page-unreachable", "dns"],
        pageUnreachable: {
          code: "cross_host_redirect",
          message: "The site redirects to another host.",
          redirectHost: "app.example.com",
        },
      }),
    ),
  });
  assert.equal(code, EXIT.INCOMPLETE);
  assert.equal(EXIT.INCOMPLETE, 3);
  assert.match(stderr, /Not checked: The page itself/);
  assert.match(stderr, /DNS records/);
  assert.match(
    stderr,
    /Page unreachable: The site redirects to another host\./,
  );
  assert.match(stderr, /^It redirects to another host: app\.example\.com$/m);
  assert.match(stderr, /--allow-incomplete/);
});

test("cli: a bot challenge exits EXIT.INCOMPLETE, not 0 with zero findings", async () => {
  const { code, stderr } = await runCli(SCAN_ARGS, {
    routes: routesFor(completedWith({ incomplete: ["bot-challenge"] })),
  });
  assert.equal(code, EXIT.INCOMPLETE);
  assert.match(stderr, /bot challenge/);
});

test("cli: --allow-incomplete passes the scan but still says what was not checked", async () => {
  const { code, stderr } = await runCli([...SCAN_ARGS, "--allow-incomplete"], {
    routes: routesFor(completedWith({ incomplete: ["bot-challenge"] })),
  });
  assert.equal(code, EXIT.OK);
  assert.match(stderr, /Not checked: The page, its headers and its files/);
});

test("cli: an area that is not a blocking one is reported and passes, until --fail-on-incomplete", async () => {
  const routes = routesFor(completedWith({ incomplete: ["dns"] }));
  const plain = await runCli(SCAN_ARGS, { routes });
  assert.equal(plain.code, EXIT.OK);
  assert.match(plain.stderr, /Not checked: DNS records/);

  const strict = await runCli([...SCAN_ARGS, "--fail-on-incomplete"], {
    routes,
  });
  assert.equal(strict.code, EXIT.INCOMPLETE);
});

test("cli: a failed gate wins over an incomplete scan", async () => {
  const { code, stderr } = await runCli(SCAN_ARGS, {
    routes: routesFor(
      completedWith(
        { incomplete: ["bot-challenge"] },
        { ...CLEAN, critical: 1, total: 1 },
      ),
    ),
  });
  assert.equal(code, EXIT.GATE_FAILED);
  assert.match(stderr, /1 critical finding\(s\) exceed the max of 0/);
  assert.match(stderr, /Not checked:/);
});

test("cli: --json keeps stdout one document when the scan was incomplete", async () => {
  const { code, stdout, stderr } = await runCli([...SCAN_ARGS, "--json"], {
    routes: routesFor(completedWith({ incomplete: ["page-unreachable"] })),
  });
  assert.equal(code, EXIT.INCOMPLETE);
  assert.deepEqual(JSON.parse(stdout).incomplete, ["page-unreachable"]);
  assert.match(stderr, /Not checked:/);
});

test("parseArgs: --allow-incomplete and --fail-on-incomplete contradict each other", () => {
  assert.match(
    parseArgs(["scan", "u", "--allow-incomplete", "--fail-on-incomplete"])
      .error,
    /cannot be used together/,
  );
  const o = parseArgs(["scan", "u", "--fail-on-incomplete"]);
  assert.equal(o.failOnIncomplete, true);
  assert.equal(o.allowIncomplete, false);
});

// ── Suppressed findings: the gate and the report must agree ─────────────

test("gateCounts: findings marked a false positive are not counted, unless asked", () => {
  const result = {
    summary: { critical: 2, high: 1, total: 3 },
    findings: [
      finding("critical"),
      finding("critical", true),
      finding("high", true),
      finding("low"),
      { severity: "info" },
      null,
    ],
  };
  assert.deepEqual(gateCounts(result), {
    critical: 1,
    high: 0,
    medium: 0,
    low: 1,
    total: 3,
    suppressed: 2,
    unreadable: null,
  });
  assert.deepEqual(gateCounts(result, { includeSuppressed: true }), {
    critical: 2,
    high: 1,
    medium: 0,
    low: 1,
    total: 5,
    suppressed: 0,
    unreadable: null,
  });
});

test("gateCounts: an entry that is not an object is not a finding, as in the jq filters", () => {
  const counts = gateCounts({
    summary: {},
    findings: [finding("high"), [finding("critical")], "x", 3, null],
  });
  assert.equal(counts.high, 1);
  assert.equal(counts.critical, 0);
  assert.equal(counts.total, 1);
  assert.equal(counts.suppressed, 0);
});

test("gateCounts: with no findings array it falls back to the summary", () => {
  assert.deepEqual(gateCounts({ summary: { critical: 2, medium: 4 } }), {
    critical: 2,
    high: 0,
    medium: 4,
    low: 0,
    total: 0,
    suppressed: 0,
    unreadable: null,
  });
});

// The Action and the GitLab template exit 2 on a summary count they cannot
// compare. Number(value) || 0 read "lots" and NaN as 0 and took -1 as it was,
// so a summary-only result failed open in the CLI alone.
test("gateCounts: a summary count that is not a whole number is named, not read as a number", () => {
  for (const [bad, field] of [
    ["lots", "critical"],
    ["3", "high"],
    [-1, "medium"],
    [2.5, "low"],
    [1e19, "total"],
    [1e9, "critical"],
    [true, "high"],
    [[1], "medium"],
    [{ n: 1 }, "low"],
    [Number.NaN, "total"],
  ]) {
    const counts = gateCounts({ summary: { ...CLEAN, [field]: bad } });
    assert.equal(counts.unreadable, field, JSON.stringify(bad));
  }
  assert.equal(
    gateCounts({ summary: { critical: "x", total: "y" } }).unreadable,
    "critical",
  );
});

test("gateCounts: a missing, null or false summary count reads as 0, and the largest nine-digit count is taken", () => {
  const counts = gateCounts({
    summary: { critical: null, high: false, low: 999_999_999, total: 0 },
  });
  assert.deepEqual(counts, {
    critical: 0,
    high: 0,
    medium: 0,
    low: 999_999_999,
    total: 0,
    suppressed: 0,
    unreadable: null,
  });
});

test("cli: a summary count that is not a whole number exits 2 without judging the gate", async () => {
  const body = completedWith({}, { ...CLEAN, critical: "lots" });
  const { code, stdout, stderr } = await runCli(SCAN_ARGS, {
    routes: routesFor(body),
  });
  assert.equal(code, EXIT.ERROR);
  assert.match(
    stderr,
    /Scan s1 reported a critical count that is not a whole number, so the thresholds cannot be judged\./,
  );
  assert.doesNotMatch(stderr, /lots/);
  assert.doesNotMatch(stdout, /Scan complete/);
});

test("hasSummary: only an object counts", () => {
  assert.equal(hasSummary({ summary: {} }), true);
  for (const bad of [
    null,
    undefined,
    {},
    { summary: null },
    { summary: [] },
    { summary: "1" },
    "x",
  ]) {
    assert.equal(hasSummary(bad), false, JSON.stringify(bad));
  }
});

test("cli: a finding the owner marked a false positive does not fail the gate", async () => {
  const body = completedWith(
    { findings: [finding("critical", true), finding("low")] },
    { ...CLEAN, critical: 1, low: 1, total: 2 },
  );
  const { code, stdout } = await runCli(SCAN_ARGS, {
    routes: routesFor(body),
  });
  assert.equal(code, EXIT.OK);
  assert.match(stdout, /critical=0 high=0 medium=0 low=1 total=1/);
  assert.match(stdout, /1 suppressed by false-positive verdicts/);
});

test("cli: --include-suppressed counts them again", async () => {
  const body = completedWith(
    { findings: [finding("critical", true)] },
    { ...CLEAN, critical: 1, total: 1 },
  );
  const { code, stderr } = await runCli(
    [...SCAN_ARGS, "--include-suppressed"],
    { routes: routesFor(body) },
  );
  assert.equal(code, EXIT.GATE_FAILED);
  assert.match(stderr, /1 critical finding\(s\) exceed the max of 0/);
});

test("cli: a completed result with no summary object is an error, not zero findings", async () => {
  const { code, stdout, stderr } = await runCli([...SCAN_ARGS, "--json"], {
    routes: routesFor({ status: "completed", result: { findings: [] } }),
  });
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /no summary object/);
  const doc = JSON.parse(stdout);
  assert.equal(doc.ok, false);
  assert.equal(doc.scanId, "s1");
});

test("cli: a completed status with no result is reported as that, not as a timeout", async () => {
  const { code, stderr } = await runCli(SCAN_ARGS, {
    routes: routesFor({ status: "completed" }),
  });
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /no summary object/);
  assert.doesNotMatch(stderr, /Timed out/);
});

// ── Output hygiene ──────────────────────────────────────────────────────

test("cli: --report json to stdout is a document that parses", async () => {
  const { code, stdout, stderr } = await runCli(
    [...SCAN_ARGS, "--report", "json"],
    {
      routes: routesFor(completedWith({}), {
        "/history/": { body: '{"scan":{"id":1}}' },
      }),
    },
  );
  assert.equal(code, EXIT.OK);
  assert.deepEqual(JSON.parse(stdout), { scan: { id: 1 } });
  assert.match(stderr, /Started scan s1/);
  assert.match(stderr, /Scan complete:/);
});

test("cli: a report that already ends in a newline does not get a second one", async () => {
  const { stdout } = await runCli([...SCAN_ARGS, "--report", "md"], {
    routes: routesFor(completedWith({}), {
      "/history/": { body: "# Scan report\n" },
    }),
  });
  assert.equal(stdout, "# Scan report\n");
});

// ── The report step never overrides the gate ────────────────────────────

const FAILING_GATE = completedWith({}, { ...CLEAN, critical: 2, total: 2 });

test("cli: a report the API refuses does not turn a failed gate into exit 2", async () => {
  for (const status of [403, 429, 500]) {
    const { code, stderr } = await runCli(
      [
        ...SCAN_ARGS,
        "--report",
        "sarif",
        "--out",
        path.join(tmpdir(), "x.sarif"),
      ],
      {
        routes: routesFor(FAILING_GATE, {
          "/history/": { status, body: { error: "nope" } },
        }),
      },
    );
    assert.equal(code, EXIT.GATE_FAILED, `report HTTP ${status}`);
    assert.match(
      stderr,
      new RegExp(`Could not download the sarif report \\(HTTP ${status}\\)`),
    );
    assert.match(stderr, /2 critical finding\(s\)/);
  }
});

test("cli: a report download the server fails once is tried again", async () => {
  for (const failure of [502, "cut off"]) {
    let reports = 0;
    const { code, stdout, stderr } = await runCliWithHandler(
      [...SCAN_ARGS, "--report", "md"],
      (req, res) => {
        if (!req.url.startsWith("/history/")) {
          res.writeHead(200, JSON_HEADERS);
          res.end(
            JSON.stringify(
              req.url.startsWith("/scan/status/")
                ? completedWith({})
                : { scanId: "s1" },
            ),
          );
          return;
        }
        reports += 1;
        if (reports > 1) res.end("# report");
        else if (failure === 502) res.writeHead(502).end("bad gateway");
        else res.destroy();
      },
    );
    assert.equal(code, EXIT.OK, `${failure}: ${stderr}`);
    assert.equal(stdout, "# report\n");
    assert.equal(reports, 2);
    assert.match(stderr, /Report download failed \(.+\); retrying \(1\/2\)\./);
  }
});

test("cli: a report download is given up after two retries, and a refusal at once", async () => {
  for (const [status, requests] of [
    [503, 3],
    [403, 1],
  ]) {
    const run = await runCli([...SCAN_ARGS, "--report", "md"], {
      routes: routesFor(completedWith({}), {
        "/history/": { status, body: { error: "nope" } },
      }),
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(
      run.stderr,
      new RegExp(`Could not download the md report \\(HTTP ${status}\\)`),
    );
    const asked = run.requests.filter((r) => r.url.startsWith("/history/"));
    assert.equal(asked.length, requests, `HTTP ${status}`);
  }
});

test("parseArgs: an API base that is not a whole http or https URL is refused", () => {
  // "http://" joined to "/scan" is http://scan/: the key went to a host of
  // that name, unencrypted, past the check for plain http.
  for (const base of [
    "http://",
    "http:",
    "https://",
    "/",
    "scan.example/api/v4",
    "localhost:3000/api/v4",
    "ftp://scan.example",
  ]) {
    for (const more of [[], ["--allow-insecure"]]) {
      const { error } = parseArgs(["scan", "u", "--api-base", base, ...more]);
      assert.match(error ?? "", /--api-base must be a whole URL/, base);
    }
    assert.equal(parseArgs(["--help", "--api-base", base]).error, undefined);
  }
});

test("parseArgs: an API base loses the slash and spaces at its end", () => {
  const base = "https://scan.example/api/v4";
  for (const typed of [base, `${base}/`, `${base}//`, ` ${base}/ `]) {
    assert.equal(
      parseArgs(["scan", "u", "--api-base", typed]).apiBase,
      base,
      JSON.stringify(typed),
    );
  }
});

test("cli: a report body that is cut off is recorded, and the gate still decides", async () => {
  const truncated = (req, res) => {
    if (req.url.startsWith("/history/")) {
      res.writeHead(200, { "Content-Length": "500" });
      res.write("# partial");
      setTimeout(() => res.destroy(), 20);
      return;
    }
    res.writeHead(200, JSON_HEADERS);
    res.end(
      req.url.startsWith("/scan/status/")
        ? JSON.stringify(FAILING_GATE)
        : JSON.stringify({ scanId: "s1" }),
    );
  };
  const { code, stderr } = await runCliWithHandler(
    [...SCAN_ARGS, "--report", "md"],
    truncated,
  );
  assert.equal(code, EXIT.GATE_FAILED);
  assert.match(stderr, /Could not download the md report/);
});

test("cli: --json plus a failed report is still one document on stdout", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  try {
    const { code, stdout, stderr } = await runCli(
      [
        ...SCAN_ARGS,
        "--json",
        "--report",
        "md",
        "--out",
        path.join(dir, "r.md"),
      ],
      {
        routes: routesFor(completedWith({}), {
          "/history/": { status: 500, body: { error: "boom" } },
        }),
      },
    );
    assert.equal(code, EXIT.ERROR);
    const doc = JSON.parse(stdout);
    assert.equal(doc.ok, undefined, "the raw result, not a failure document");
    assert.deepEqual(doc.summary, CLEAN);
    assert.match(stderr, /Could not download the md report \(HTTP 500\)/);
    assert.equal(existsSync(path.join(dir, "r.md")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: a report that cannot be written fails the run, but not a failed gate", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  try {
    // The path is a directory: its folder exists, so the run starts, and the
    // write fails only once there is a report to put there.
    const routes = (body) =>
      routesFor(body, { "/history/": { body: "# report" } });
    const clean = await runCli([...SCAN_ARGS, "--report", "md", "--out", dir], {
      routes: routes(completedWith({})),
    });
    assert.equal(clean.code, EXIT.ERROR);
    assert.match(clean.stderr, /Could not write/);

    const failing = await runCli(
      [...SCAN_ARGS, "--report", "md", "--out", dir],
      { routes: routes(FAILING_GATE) },
    );
    assert.equal(failing.code, EXIT.GATE_FAILED);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: an incomplete scan outranks a report failure", async () => {
  const { code } = await runCli(
    [
      ...SCAN_ARGS,
      "--report",
      "sarif",
      "--out",
      path.join(tmpdir(), "y.sarif"),
    ],
    {
      routes: routesFor(completedWith({ incomplete: ["bot-challenge"] }), {
        "/history/": { status: 500, body: {} },
      }),
    },
  );
  assert.equal(code, EXIT.INCOMPLETE);
});

test("cli: an unexpected error in --json mode is still a failure document", async () => {
  // The create response is cut off mid-body, so reading it throws outside any
  // try block and lands in the last-resort handler.
  const { code, stdout, stderr } = await runCliWithHandler(
    ["scan", "https://target.example", "--api-key", "k", "--json"],
    (req, res) => {
      res.writeHead(200, { ...JSON_HEADERS, "Content-Length": "200" });
      res.write('{"scanId":');
      setTimeout(() => res.destroy(), 20);
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Unexpected error/);
  const doc = JSON.parse(stdout);
  assert.equal(doc.ok, false);
  assert.match(doc.error, /Unexpected error/);
});

// ── failureKind and the --json failure document ─────────────────────────

test("cli: a failed scan names its kind in the message and the --json document", async () => {
  const body = {
    status: "failed",
    error: "Could not reach the target.",
    failureKind: "target_unreachable",
  };
  const human = await runCli(SCAN_ARGS, { routes: routesFor(body) });
  assert.equal(human.code, EXIT.ERROR);
  assert.match(
    human.stderr,
    /Scan failed: Could not reach the target\. \[target_unreachable\]/,
  );

  const machine = await runCli([...SCAN_ARGS, "--json"], {
    routes: routesFor(body),
  });
  const doc = JSON.parse(machine.stdout);
  assert.equal(doc.ok, false);
  assert.equal(doc.failureKind, "target_unreachable");
  assert.equal(doc.scanId, "s1");
});

test("cli: a newline in a failed scan's error or kind stays on the one line", async () => {
  const { stderr } = await runCli([...SCAN_ARGS], {
    routes: routesFor({
      status: "failed",
      error: "boom\n::add-mask::secret %0A",
      failureKind: "kind\n::set-output name=x::y",
    }),
  });
  assert.doesNotMatch(stderr, /^::/m);
  assert.match(
    stderr,
    /Scan failed: boom::add-mask::secret 0A \[kind::set-output name=x::y\]/,
  );
});

test("cli: a failed scan from a server that sends no kind prints none", async () => {
  const { stderr, stdout } = await runCli([...SCAN_ARGS, "--json"], {
    routes: routesFor({ status: "failed", error: "DNS lookup failed" }),
  });
  assert.match(stderr, /Scan failed: DNS lookup failed\n/);
  assert.equal("failureKind" in JSON.parse(stdout), false);
});

test("cli: the API's statusCode on a refused start reaches the --json document", async () => {
  const { code, stdout } = await runCli(
    ["scan", "https://t.example", "--api-key", "k", "--json"],
    {
      routes: {
        "/scan": {
          status: 403,
          body: {
            error: "Verify this domain first.",
            statusCode: "DOMAIN_NOT_VERIFIED",
          },
        },
      },
    },
  );
  assert.equal(code, EXIT.ERROR);
  const doc = JSON.parse(stdout);
  assert.equal(doc.status, 403);
  assert.equal(doc.statusCode, "DOMAIN_NOT_VERIFIED");
});

// ── 429: wait for a slot, never for a spent quota ───────────────────────

test("classifyRateLimit: tells a busy slot, a spent quota and a short limit apart", () => {
  const headers = (map) => ({ get: (k) => map[k.toLowerCase()] ?? null });
  assert.equal(
    classifyRateLimit(headers({}), { statusCode: "CONCURRENT_SCAN_LIMIT" }),
    "concurrent",
  );
  assert.equal(
    classifyRateLimit(headers({ "x-ratelimit-policy": "daily" }), {}),
    "daily",
  );
  assert.equal(
    classifyRateLimit(headers({}), { resets_at: "2026-01-02T00:00:00Z" }),
    "daily",
  );
  assert.equal(classifyRateLimit(headers({}), { error: "slow down" }), "other");
  assert.equal(classifyRateLimit(headers({}), null), "other");
});

test("createRetryPlan: waiting for a slot steps 5, 10, 20 and stops inside its cap", () => {
  assert.deepEqual(SLOT_BACKOFF_SECONDS, [5, 10, 20]);
  const waits = [];
  let waited = 0;
  for (let n = 0; ; n++) {
    const plan = createRetryPlan({
      kind: "concurrent",
      retryAfter: null,
      concurrentRetries: n,
      otherRetries: 0,
      slotWaitedSeconds: waited,
      secondsLeft: 1,
    });
    if (!plan.retry) {
      assert.match(plan.note, /no free scan slot/);
      break;
    }
    assert.equal(plan.extendsBudget, true);
    waits.push(plan.wait);
    waited += plan.wait;
  }
  assert.deepEqual(waits.slice(0, 4), [5, 10, 20, 20]);
  assert.ok(waited <= SLOT_WAIT_CAP_SECONDS, `${waited}s waited`);
});

test("createRetryPlan: a Retry-After is honoured for a slot, floored at a second, and capped", () => {
  const base = {
    kind: "concurrent",
    concurrentRetries: 0,
    otherRetries: 0,
    slotWaitedSeconds: 0,
    secondsLeft: 1,
  };
  assert.equal(createRetryPlan({ ...base, retryAfter: 15 }).wait, 15);
  assert.equal(createRetryPlan({ ...base, retryAfter: 0 }).wait, 1);
  assert.equal(createRetryPlan({ ...base, retryAfter: 600 }).retry, false);
});

test("createRetryPlan: a spent daily quota is never retried, whatever Retry-After says", () => {
  const plan = createRetryPlan({
    kind: "daily",
    retryAfter: 0,
    concurrentRetries: 0,
    otherRetries: 0,
    slotWaitedSeconds: 0,
    secondsLeft: 1000,
  });
  assert.equal(plan.retry, false);
  assert.match(plan.note, /daily scan quota/);
});

test("createRetryPlan: any other 429 needs a Retry-After that fits, at most three times", () => {
  const base = {
    kind: "other",
    concurrentRetries: 0,
    otherRetries: 0,
    slotWaitedSeconds: 0,
    secondsLeft: 100,
  };
  assert.equal(createRetryPlan({ ...base, retryAfter: 10 }).retry, true);
  assert.equal(createRetryPlan({ ...base, retryAfter: null }).retry, false);
  assert.equal(createRetryPlan({ ...base, retryAfter: 100 }).retry, false);
  assert.equal(
    createRetryPlan({ ...base, retryAfter: 1, otherRetries: 3 }).retry,
    false,
  );
});

test("cli: a busy slot is waited out even without a Retry-After, and the wait is not spent from --timeout", async () => {
  // --timeout 3 is shorter than the first backoff step (5s). If the wait came
  // out of that budget the scan would be reported as a timeout before it
  // started.
  const started = Date.now();
  const { code, requests } = await runCli([...SCAN_ARGS, "--timeout", "3"], {
    routes: routesFor(completedWith({}), {
      "/scan": [
        {
          status: 429,
          body: {
            error: "You already have 1 scan running.",
            statusCode: "CONCURRENT_SCAN_LIMIT",
          },
        },
        { body: { scanId: "s2" } },
      ],
    }),
  });
  assert.equal(code, EXIT.OK);
  assert.equal(requests.filter((r) => r.method === "POST").length, 2);
  assert.ok(
    Date.now() - started >= 4500,
    "it waited for the first backoff step",
  );
});

test("cli: a busy slot honours the Retry-After the server sends", async () => {
  const { code, stdout } = await runCli(SCAN_ARGS, {
    routes: routesFor(completedWith({}), {
      "/scan": [
        {
          status: 429,
          body: { error: "busy", statusCode: "CONCURRENT_SCAN_LIMIT" },
          headers: { "Retry-After": "1" },
        },
        { body: { scanId: "s2" } },
      ],
    }),
  });
  assert.equal(code, EXIT.OK);
  assert.match(
    stdout,
    /Another scan is already running on this account; retrying in 1s/,
  );
});

test("cli: a spent daily quota is reported and not retried", async () => {
  const { code, stderr, requests } = await runCli(SCAN_ARGS, {
    routes: {
      "/scan": {
        status: 429,
        body: {
          error: "Rate limit exceeded.",
          resets_at: "2026-01-02T00:00:00Z",
        },
        headers: { "X-RateLimit-Policy": "daily", "Retry-After": "0" },
      },
    },
  });
  assert.equal(code, EXIT.ERROR);
  assert.equal(requests.length, 1, "no second attempt");
  assert.match(stderr, /Failed to start scan \(HTTP 429\)/);
  assert.match(stderr, /daily scan quota or your key's request budget is spent/);
});

test("cli: a 429 with no Retry-After and no busy-slot code is not retried", async () => {
  const { code, requests } = await runCli(SCAN_ARGS, {
    routes: { "/scan": { status: 429, body: { error: "slow down" } } },
  });
  assert.equal(code, EXIT.ERROR);
  assert.equal(requests.length, 1);
});

// ── Arguments ───────────────────────────────────────────────────────────

test("parseArgs: --max-critical and --max-high reject a negative, --max-medium keeps -1", () => {
  for (const flag of ["--max-critical", "--max-high"]) {
    assert.match(
      parseArgs(["scan", "u", flag, "-1"]).error,
      new RegExp(`${flag} must be at least 0, got -1`),
    );
    assert.equal(parseArgs(["scan", "u", flag, "0"]).error, undefined);
  }
  const medium = parseArgs(["scan", "u", "--max-medium", "-1"]);
  assert.equal(medium.error, undefined);
  assert.equal(medium.maxMedium, -1);
});

test("insecureApiBase: plain http is only fine to this machine", () => {
  assert.equal(insecureApiBase("https://vulnradar.dev/api/v3"), null);
  for (const loopback of [
    "http://localhost:3000/api/v3",
    "http://127.0.0.1:3000/api/v3",
    "http://127.1.2.3/api/v3",
    "http://[::1]:3000/api/v3",
    "http://app.localhost/api/v3",
  ]) {
    assert.equal(insecureApiBase(loopback), null, loopback);
  }
  assert.equal(
    insecureApiBase("http://scan.internal:8080/api/v3"),
    "scan.internal:8080",
  );
  assert.equal(insecureApiBase("not a url"), null);
});

test("parseArgs: a plain http API base is refused unless it is loopback or --allow-insecure", () => {
  const refused = parseArgs([
    "scan",
    "u",
    "--api-base",
    "http://scan.internal/api/v3",
  ]);
  assert.match(refused.error, /plain http:\/\/ to scan\.internal/);
  assert.match(refused.error, /--allow-insecure/);

  assert.equal(
    parseArgs([
      "scan",
      "u",
      "--api-base",
      "http://scan.internal/api/v3",
      "--allow-insecure",
    ]).error,
    undefined,
  );
  assert.equal(
    parseArgs(["scan", "u", "--api-base", "http://localhost:3000/api/v3"])
      .error,
    undefined,
  );
  // Help and version send nothing, so a bad base must not block them.
  assert.equal(
    parseArgs(["--help", "--api-base", "http://scan.internal/api/v3"]).error,
    undefined,
  );
});

test("cli: a plain http API base to another host exits before sending the key anywhere", async () => {
  const result = await new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      [
        CLI,
        "scan",
        "https://x.example",
        "--api-key",
        "k",
        "--api-base",
        "http://scan.internal/api/v3",
      ],
      (err, stdout, stderr) => {
        if (err && typeof err.code !== "number") return reject(err);
        resolve({ code: err ? err.code : 0, stderr });
      },
    );
  });
  assert.equal(result.code, EXIT.ERROR);
  assert.match(result.stderr, /plain http:\/\//);
});

test("cli: a negative threshold is refused before any request is made", async () => {
  const { code, stderr, requests } = await runCli(
    [...SCAN_ARGS, "--max-high", "-1"],
    { routes: routesFor(completedWith({})) },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /--max-high must be at least 0/);
  assert.equal(requests.length, 0);
});

test("cli: --out creates its folder before the scan, and writes the report into it", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "nested", "missing", "report.md");
  try {
    const { code } = await runCli(
      [...SCAN_ARGS, "--report", "md", "--out", out],
      {
        routes: routesFor(completedWith({}), {
          "/history/": { body: "# Scan report" },
        }),
      },
    );
    assert.equal(code, EXIT.OK);
    assert.equal(readFileSync(out, "utf8"), "# Scan report");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: an --out folder that cannot be created is refused before the scan is started", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  try {
    const blocker = path.join(dir, "blocker");
    writeFileSync(blocker, "a file where a folder is needed");
    const { code, stderr, requests } = await runCli(
      [
        ...SCAN_ARGS,
        "--report",
        "md",
        "--out",
        path.join(blocker, "sub", "r.md"),
      ],
      { routes: routesFor(completedWith({})) },
    );
    assert.equal(code, EXIT.ERROR);
    assert.match(stderr, /Could not create the folder/);
    assert.equal(requests.length, 0, "no scan was started and charged");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── Polling ─────────────────────────────────────────────────────────────

test("logSafe: removes control characters and the percent sign, and nothing else", () => {
  assert.equal(logSafe("a\nb\r\tc\u0007\u007f%0Ad"), "abc0Ad");
  assert.equal(
    logSafe("Could not reach the target (HTTP 502): try again."),
    "Could not reach the target (HTTP 502): try again.",
  );
});

test("describeNotChecked: a newline in the page message or the host cannot start a line", () => {
  const lines = describeNotChecked({
    areas: [{ slug: "page", label: "the page" }],
    pageUnreachable: {
      message: "down\n::add-mask::secret",
      redirectHost: "evil.example%0A::set-output name=x::y",
    },
  });
  assert.equal(lines.length, 3);
  for (const line of lines) assert.doesNotMatch(line, /[\n%]/);
  assert.equal(lines[1], "Page unreachable: down::add-mask::secret");
});

test("describeProgress: a newline in the category cannot start a line", () => {
  assert.equal(
    describeProgress({ currentCategory: "ssl\n::add-mask::secret" }),
    "Scanning: ssl::add-mask::secret",
  );
  assert.equal(describeProgress({ currentCategory: "\n" }), null);
});

test("describeProgress: names the category and the count, and nothing when there is none", () => {
  assert.equal(
    describeProgress({
      currentCategory: "headers",
      categoriesCompleted: 1,
      categoriesTotal: 5,
    }),
    "Scanning: headers (1/5)",
  );
  assert.equal(describeProgress({ currentCategory: "ssl" }), "Scanning: ssl");
  assert.equal(describeProgress({ status: "running" }), null);
});

/** A poll sequence: the nth status request gets entry n, the last one repeating. */
function pollingHandler(sequence, hits = { polls: 0 }) {
  return (req, res) => {
    if (req.url.startsWith("/scan/status/")) {
      const entry = sequence[Math.min(hits.polls, sequence.length - 1)];
      hits.polls += 1;
      res.writeHead(entry.status ?? 200, JSON_HEADERS);
      res.end(
        typeof entry.body === "string"
          ? entry.body
          : JSON.stringify(entry.body),
      );
      return;
    }
    res.writeHead(200, JSON_HEADERS);
    res.end(JSON.stringify({ scanId: "s1" }));
  };
}

test("cli: a progress line appears when the category moves, not on every poll", async () => {
  const running = (category, done) => ({
    body: {
      status: "running",
      currentCategory: category,
      categoriesCompleted: done,
      categoriesTotal: 5,
    },
  });
  const { code, stdout } = await runCliWithHandler(
    SCAN_ARGS,
    pollingHandler([
      running("headers", 1),
      running("headers", 1),
      running("ssl", 2),
      { body: completedWith({}) },
    ]),
  );
  assert.equal(code, EXIT.OK);
  assert.equal(stdout.match(/Scanning: headers \(1\/5\)/g)?.length, 1);
  assert.equal(stdout.match(/Scanning: ssl \(2\/5\)/g)?.length, 1);
});

test("cli: progress goes to stderr under --json, so stdout stays one document", async () => {
  const { stdout, stderr } = await runCliWithHandler(
    [...SCAN_ARGS, "--json"],
    pollingHandler([
      {
        body: {
          status: "running",
          currentCategory: "dns",
          categoriesCompleted: 0,
          categoriesTotal: 3,
        },
      },
      { body: completedWith({}) },
    ]),
  );
  assert.match(stderr, /Scanning: dns \(0\/3\)/);
  assert.deepEqual(JSON.parse(stdout).summary, CLEAN);
});

test("cli: one last poll after the deadline finds a scan that finished meanwhile, and sleeping never overshoots it", async () => {
  const hits = { polls: 0 };
  const started = Date.now();
  const { code } = await runCliWithHandler(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--timeout",
      "1",
      "--poll-interval",
      "5",
    ],
    pollingHandler(
      [{ body: { status: "running" } }, { body: completedWith({}) }],
      hits,
    ),
  );
  assert.equal(code, EXIT.OK);
  assert.equal(hits.polls, 2);
  // The 5s interval was clamped to the 1s that was left.
  assert.ok(Date.now() - started < 4500, "slept past the deadline");
});

test("cli: a sleep that ends just short of the deadline is followed by the final poll, not a poll with no time left", async () => {
  // The last sleep is clamped to the deadline, but a timer and Date.now() do
  // not agree to the millisecond, more so on a loaded CI runner, so the sleep
  // can end a hair before the deadline. The loop was then not yet past it and
  // sent a status poll bounded by the sliver that was left: the server saw
  // the request, the client aborted it, the run printed "Status poll failed",
  // and the final poll went out as a third request. The preload makes every
  // long timer fire 150ms early, which is that case made exact, and the
  // server takes longer than the sliver to answer.
  const hits = { polls: 0 };
  const poll = pollingHandler(
    [{ body: { status: "running" } }, { body: completedWith({}) }],
    hits,
  );
  const { code, stdout, stderr } = await runCliWithHandler(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--timeout",
      "1",
      "--poll-interval",
      "5",
    ],
    (req, res) => {
      if (req.url.startsWith("/scan/status/") && hits.polls > 0) {
        setTimeout(() => poll(req, res), 1000);
        return;
      }
      poll(req, res);
    },
    {
      preload: `const setTimeoutReal = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) =>
  setTimeoutReal(fn, ms >= 200 ? ms - 150 : ms, ...rest);
`,
    },
  );
  assert.equal(code, EXIT.OK, stderr);
  assert.doesNotMatch(stdout + stderr, /Status poll failed/);
  assert.equal(hits.polls, 2);
});

test("cli: a poll the deadline cuts off is the deadline, not a failed poll", async () => {
  // The floor above only covers a sliver. With 400ms left the poll is allowed
  // to go out, and against a server that takes a second to answer the
  // deadline aborts it. That is the budget running out on schedule, and it
  // used to print "Status poll failed" and spend a failure on it. The preload
  // ends every long sleep 400ms early, which leaves exactly that gap.
  const hits = { polls: 0 };
  const poll = pollingHandler(
    [{ body: { status: "running" } }, { body: completedWith({}) }],
    hits,
  );
  const { code, stdout, stderr } = await runCliWithHandler(
    [
      "scan",
      "https://target.example",
      "--api-key",
      "k",
      "--timeout",
      "1",
      "--poll-interval",
      "5",
    ],
    (req, res) => {
      if (req.url.startsWith("/scan/status/") && hits.polls > 0) {
        setTimeout(() => poll(req, res), 1000);
        return;
      }
      poll(req, res);
    },
    {
      preload: `const setTimeoutReal = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) =>
  setTimeoutReal(fn, ms >= 500 ? ms - 400 : ms, ...rest);
`,
    },
  );
  assert.equal(code, EXIT.OK, stderr);
  assert.doesNotMatch(stdout + stderr, /Status poll failed/);
});

test("cli: a poll that times out with the deadline still far off is a failed poll", async () => {
  // The other side of the rule above: only a timeout at the deadline is the
  // deadline. Each request is capped at half a second here and the server
  // sits on the first poll, with almost all of --timeout still unspent.
  const poll = pollingHandler([{ body: completedWith({}) }]);
  let statusRequests = 0;
  const { code, stdout, stderr } = await runCliWithHandler(
    [...SCAN_ARGS, "--timeout", "30"],
    (req, res) => {
      if (req.url.startsWith("/scan/status/") && ++statusRequests === 1) {
        setTimeout(() => res.destroy(), 1500);
        return;
      }
      poll(req, res);
    },
    {
      preload: `const timeoutReal = AbortSignal.timeout.bind(AbortSignal);
AbortSignal.timeout = (ms) => timeoutReal(Math.min(ms, 500));
`,
    },
  );
  assert.equal(code, EXIT.OK, stderr);
  assert.match(
    stdout + stderr,
    /Status poll failed \(the request timed out\); retrying \(1\/5\)/,
  );
});

test("createRetryPlan: a retry is not made when too little of the timeout would be left to send it", () => {
  const short = {
    kind: "other",
    concurrentRetries: 0,
    otherRetries: 0,
    slotWaitedSeconds: 0,
  };
  // Retry-After fits, but the POST would leave with 100ms to live: long
  // enough for the server to start and charge the scan, too short to hear
  // about it.
  assert.equal(
    createRetryPlan({ ...short, retryAfter: 10, secondsLeft: 10.1 }).retry,
    false,
  );
  assert.equal(
    createRetryPlan({ ...short, retryAfter: 10, secondsLeft: 10.25 }).retry,
    true,
  );
  // A wait for a slot is added to the deadline, so it costs nothing, but what
  // was left before the wait is all the retry would have.
  const slot = { ...short, kind: "concurrent", retryAfter: 5 };
  assert.equal(createRetryPlan({ ...slot, secondsLeft: 0.1 }).retry, false);
  assert.match(
    createRetryPlan({ ...slot, secondsLeft: 0.1 }).note,
    /--timeout/,
  );
  assert.equal(createRetryPlan({ ...slot, secondsLeft: 0.25 }).retry, true);
});

test("cli: a rate limit that would leave no time to send the retry is reported, and the retry is not sent", async () => {
  const { code, stderr, requests } = await runCli(
    [...SCAN_ARGS, "--timeout", "1.1"],
    {
      routes: {
        "/scan/status/": { body: completed({ critical: 0, high: 0 }) },
        "/scan": [
          {
            status: 429,
            body: { error: "slow down" },
            headers: { "Retry-After": "1" },
          },
          { body: { scanId: "s2" } },
        ],
      },
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Failed to start scan \(HTTP 429\): .*slow down/);
  assert.equal(requests.filter((r) => r.method === "POST").length, 1);
});

test("cli: a deadline that passes before the retry is sent says so, not just 'Error'", async () => {
  // The plan left time for the retry, and then the wait ran long, as a timer
  // on a loaded runner does. The error had no message, and describeFetchError
  // fell back to printing the class name.
  let posts = 0;
  const { code, stderr } = await runCliWithHandler(
    [...SCAN_ARGS, "--timeout", "2"],
    (_req, res) => {
      posts += 1;
      res.writeHead(429, { ...JSON_HEADERS, "Retry-After": "1" });
      res.end(JSON.stringify({ error: "slow down" }));
    },
    {
      preload: `const setTimeoutReal = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) =>
  setTimeoutReal(fn, ms >= 500 ? ms + 1500 : ms, ...rest);
`,
    },
  );
  assert.equal(code, EXIT.ERROR);
  assert.equal(posts, 1);
  assert.match(stderr, /Could not reach .*--timeout ran out/);
  assert.doesNotMatch(stderr, /: Error$/m);
});

test("cli: a timeout says the scan is still running, unless --cancel-on-timeout stopped it", async () => {
  const deletes = [];
  const handler = (req, res) => {
    if (req.method === "DELETE") {
      deletes.push(req.url);
      res.writeHead(200, JSON_HEADERS);
      res.end('{"status":"failed","cancelled":true}');
      return;
    }
    pollingHandler([{ body: { status: "running" } }])(req, res);
  };
  const args = [
    "scan",
    "https://target.example",
    "--api-key",
    "k",
    "--timeout",
    "1",
    "--poll-interval",
    "1",
  ];

  const left = await runCliWithHandler(args, handler);
  assert.equal(left.code, EXIT.ERROR);
  assert.match(left.stderr, /Timed out after 1s waiting for scan s1/);
  assert.match(left.stderr, /still running on the server/);
  assert.deepEqual(deletes, []);

  const cancelled = await runCliWithHandler(
    [...args, "--cancel-on-timeout"],
    handler,
  );
  assert.equal(cancelled.code, EXIT.ERROR);
  assert.match(cancelled.stderr, /Cancelled scan s1/);
  assert.deepEqual(deletes, ["/scan/status/s1"]);
});

test("cli: the API's 'Scan not found' 404 ends the wait at once", async () => {
  const hits = { polls: 0 };
  const { code, stderr } = await runCliWithHandler(
    SCAN_ARGS,
    pollingHandler([{ status: 404, body: { error: "Scan not found" } }], hits),
  );
  assert.equal(code, EXIT.ERROR);
  assert.equal(hits.polls, 1, "not retried");
  assert.match(stderr, /Scan s1 not found \(deleted while polling\?\)/);
});

test("cli: a bare 404 from a gateway is still retried", async () => {
  const hits = { polls: 0 };
  const { code } = await runCliWithHandler(
    SCAN_ARGS,
    pollingHandler(
      [
        { status: 404, body: "<html>not found</html>" },
        { body: completedWith({}) },
      ],
      hits,
    ),
  );
  assert.equal(code, EXIT.OK);
  assert.equal(hits.polls, 2);
});

test("cli: a poll answered with a page that is not JSON is described, with a snippet", async () => {
  const { code, stderr } = await runCliWithHandler(
    SCAN_ARGS,
    pollingHandler([{ body: "<html>captive portal</html>" }]),
  );
  assert.equal(code, EXIT.ERROR);
  assert.match(stderr, /Lost contact with the API while polling scan s1/);
  assert.match(stderr, /not JSON: <html>captive portal<\/html>/);
});

// ── Cancelling on a signal ──────────────────────────────────────────────

test("cancelScan: a DELETE that works, a scan already finished, a refusal and an unreachable server", async () => {
  const statuses = [200, 409, 404, 500];
  const seen = [];
  const server = createServer((req, res) => {
    seen.push([req.method, req.url, req.headers.authorization]);
    res.writeHead(statuses[seen.length - 1], JSON_HEADERS);
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const headers = { Authorization: "Bearer k" };
  try {
    const ok = await cancelScan(base, "7", headers);
    assert.deepEqual([ok.settled, ok.message], [true, "Cancelled scan 7."]);
    assert.equal((await cancelScan(base, "7", headers)).settled, true);
    assert.equal((await cancelScan(base, "7", headers)).settled, true);
    const refused = await cancelScan(base, "7", headers);
    assert.equal(refused.settled, false);
    assert.match(refused.message, /HTTP 500/);
    assert.deepEqual(seen[0], ["DELETE", "/scan/status/7", "Bearer k"]);
  } finally {
    server.close();
  }
  const gone = await cancelScan(base, "7", headers, 500);
  assert.equal(gone.settled, false);
  assert.match(gone.message, /Could not cancel scan 7/);
});

test("cancelScan: a server that never answers is given up on after the timeout", async () => {
  const server = createServer(() => {
    /* accept, never respond */
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const started = Date.now();
    const out = await cancelScan(
      `http://127.0.0.1:${server.address().port}`,
      "7",
      {},
      150,
    );
    assert.equal(out.settled, false);
    assert.match(out.message, /timed out/);
    assert.ok(Date.now() - started < 3000);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

/**
 * Start the CLI against a handler and hand back the live child, for the tests
 * that need to signal it mid-run.
 */
function spawnCli(args, handler) {
  return new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      const childEnv = { ...process.env };
      delete childEnv.VULNRADAR_TOKEN;
      delete childEnv.VULNRADAR_API_BASE;
      const child = spawn(
        process.execPath,
        [CLI, ...args, "--api-base", `http://127.0.0.1:${port}`],
        { env: childEnv },
      );
      const out = { stdout: "", stderr: "" };
      child.stdout.on("data", (d) => (out.stdout += d));
      child.stderr.on("data", (d) => (out.stderr += d));
      const done = new Promise((r) =>
        child.on("close", (code) => {
          server.closeAllConnections?.();
          server.close();
          r({ code, ...out });
        }),
      );
      resolve({ child, done, out });
    });
  });
}

async function waitFor(predicate, ms = 10_000) {
  const until = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > until) throw new Error("timed out waiting for the CLI");
    await new Promise((r) => setTimeout(r, 20));
  }
}

// Windows has no POSIX signals to deliver to a child: kill() ends it without
// running any handler, so there is nothing to observe there.
for (const [signal, code] of [
  ["SIGTERM", EXIT.SIGTERM],
  ["SIGINT", EXIT.SIGINT],
]) {
  test(
    `cli: ${signal} cancels the scan it started and exits ${code}`,
    { skip: process.platform === "win32" },
    async () => {
      const deletes = [];
      const { child, done, out } = await spawnCli(
        [...SCAN_ARGS, "--poll-interval", "1"],
        (req, res) => {
          if (req.method === "DELETE") {
            deletes.push(req.url);
            res.writeHead(200, JSON_HEADERS);
            res.end('{"status":"failed","cancelled":true}');
            return;
          }
          pollingHandler([{ body: { status: "running" } }])(req, res);
        },
      );
      await waitFor(() => out.stdout.includes("Started scan s1"));
      child.kill(signal);
      const result = await done;
      assert.equal(result.code, code);
      assert.deepEqual(deletes, ["/scan/status/s1"]);
      assert.match(
        result.stderr,
        new RegExp(`Received ${signal}, cancelling scan s1`),
      );
      assert.match(result.stderr, /Cancelled scan s1/);
    },
  );
}

test(
  "cli: --json prints a failure document when it is interrupted",
  { skip: process.platform === "win32" },
  async () => {
    const { child, done, out } = await spawnCli(
      [...SCAN_ARGS, "--poll-interval", "1", "--json"],
      (req, res) => {
        if (req.method === "DELETE") {
          res.writeHead(409, JSON_HEADERS);
          res.end("{}");
          return;
        }
        pollingHandler([{ body: { status: "running" } }])(req, res);
      },
    );
    await waitFor(() => out.stderr.includes("Started scan s1"));
    child.kill("SIGTERM");
    const result = await done;
    assert.equal(result.code, EXIT.SIGTERM);
    const doc = JSON.parse(result.stdout);
    assert.equal(doc.ok, false);
    assert.equal(doc.signal, "SIGTERM");
    assert.equal(doc.scanId, "s1");
  },
);

// ── A signal on the "Started scan" line, and what the CLI sends where ────

/**
 * Run the CLI with a preload that delivers `signal` to the process the moment
 * the "Started scan" line is written, which is the earliest a caller watching
 * the output can react to it.
 *
 * The line used to be printed before the SIGINT and SIGTERM handlers were
 * installed, so a signal in that window took the default action: the process
 * died and the scan kept the account's concurrency slot. The POSIX signal
 * tests above caught it about one run in two, depending on the scheduler.
 * Emitting the signal event from inside the write makes the window exact and
 * deterministic, and it runs on Windows too, where a real signal cannot be
 * delivered to a child.
 */
function runCliSignalledOnStart(args, handler, signal) {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-preload-"));
  const preload = path.join(dir, "signal-on-start.mjs");
  writeFileSync(
    preload,
    `let fired = false;
for (const stream of [process.stdout, process.stderr]) {
  const write = stream.write.bind(stream);
  stream.write = (chunk, ...rest) => {
    const done = write(chunk, ...rest);
    if (!fired && String(chunk).includes("Started scan ")) {
      fired = true;
      process.emit(${JSON.stringify(signal)}, ${JSON.stringify(signal)});
    }
    return done;
  };
}
`,
  );
  return new Promise((resolve, reject) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      const childEnv = { ...process.env };
      delete childEnv.VULNRADAR_TOKEN;
      delete childEnv.VULNRADAR_API_BASE;
      execFile(
        process.execPath,
        [
          "--import",
          pathToFileURL(preload).href,
          CLI,
          ...args,
          "--api-base",
          `http://127.0.0.1:${port}`,
        ],
        { env: childEnv },
        (err, stdout, stderr) => {
          server.closeAllConnections?.();
          server.close();
          rmSync(dir, { recursive: true, force: true });
          if (err && typeof err.code !== "number") return reject(err);
          resolve({ code: err ? err.code : 0, stdout, stderr });
        },
      );
    });
  });
}

for (const [signal, code] of [
  ["SIGTERM", EXIT.SIGTERM],
  ["SIGINT", EXIT.SIGINT],
]) {
  test(`cli: a ${signal} that lands on the "Started scan" line still cancels the scan`, async () => {
    const deletes = [];
    const result = await runCliSignalledOnStart(
      [...SCAN_ARGS, "--poll-interval", "1", "--timeout", "4"],
      (req, res) => {
        if (req.method === "DELETE") {
          deletes.push(req.url);
          res.writeHead(200, JSON_HEADERS);
          res.end('{"status":"failed","cancelled":true}');
          return;
        }
        pollingHandler([{ body: { status: "running" } }])(req, res);
      },
      signal,
    );
    assert.equal(result.code, code, result.stderr);
    assert.deepEqual(deletes, ["/scan/status/s1"]);
    assert.match(result.stderr, /Cancelled scan s1/);
  });
}

// The only file the CLI ever read was its own package.json, for the version
// in the User-Agent header, and that read is what made every request look to
// a code scanner like "network request depends on file data". The version now
// arrives as a JSON module import, so nothing read from disk at run time can
// reach a request. A readFileSync coming back would bring the alerts with it.
test("the CLI reads no file at run time, so nothing from disk reaches a request", () => {
  const source = readFileSync(CLI, "utf8");
  assert.doesNotMatch(source, /\breadFileSync\b|\breadFile\b|createReadStream/);
  const lib = readFileSync(path.join(path.dirname(CLI), "lib.mjs"), "utf8");
  assert.doesNotMatch(lib, /\bnode:fs\b|\breadFileSync\b|\breadFile\b/);
});

test("--version and the User-Agent carry the version in cli/package.json", async () => {
  const { version } = JSON.parse(
    readFileSync(path.join(path.dirname(CLI), "package.json"), "utf8"),
  );
  const printed = await runCli(["--version"]);
  assert.equal(printed.stdout.trim(), version);
  const { requests } = await runCli(SCAN_ARGS, {
    routes: routesFor(completedWith({})),
  });
  assert.ok(requests.length > 0);
  for (const r of requests) {
    assert.equal(r.headers["user-agent"], `vulnradar-cli/${version}`);
  }
});

// The scan id comes from the API's reply and is put into the next URL. Read
// raw, an id with a "/" or ".." in it was resolved as a path, so a reply of
// "../../keys/5" sent the status polls, the report download and the cancel
// DELETE, all with the Bearer key, to a path outside the scan endpoints. An id
// like that is refused further down; one that fits the rule is one path segment
// in every request.
test("cli: a scan id from the API stays one path segment in every request it makes", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "report.md");
  try {
    const { code, requests } = await runCli(
      [...SCAN_ARGS, "--report", "md", "--out", out],
      {
        routes: {
          "/scan/status/": { body: completedWith({}) },
          "/scan": { body: { scanId: "a1B2_c3-d4" } },
          "/history/": { body: "# Scan report" },
        },
      },
    );
    const urls = requests.map((r) => r.url);
    assert.equal(code, EXIT.OK, urls.join(", "));
    assert.ok(urls.includes("/scan/status/a1B2_c3-d4"), urls.join(", "));
    assert.ok(
      urls.includes("/history/a1B2_c3-d4/report?format=md"),
      urls.join(", "),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reportRequestUrl and cancelScan encode the scan id as one path segment", async () => {
  assert.equal(
    reportRequestUrl("https://api.example/api/v3", "../../keys/5", {
      report: "sarif",
    }),
    "https://api.example/api/v3/history/..%2F..%2Fkeys%2F5/report?format=sarif",
  );
  const seen = [];
  const server = createServer((req, res) => {
    seen.push([req.method, req.url]);
    res.writeHead(200, JSON_HEADERS);
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    await cancelScan(
      `http://127.0.0.1:${server.address().port}`,
      "../../keys/5",
      {},
    );
    assert.deepEqual(seen, [["DELETE", "/scan/status/..%2F..%2Fkeys%2F5"]]);
  } finally {
    server.close();
  }
});

// Encoding leaves "." alone, and the URL parser resolves a "." or ".." segment
// before the request is sent, and the id is printed raw in the job log, so
// anything outside the alphabet the Action and the GitLab template accept is
// refused outright.
test("isScanIdSegment accepts only the alphabet the shell gates accept", () => {
  for (const id of ["s1", "0123456789abcdef0123456789abcdef", 42, "a_B-3"]) {
    assert.equal(isScanIdSegment(id), true, JSON.stringify(id));
  }
  for (const id of [
    ".",
    "..",
    "",
    "../../keys/5",
    "a/b",
    "a.b",
    "abc\n::add-mask::forged",
    "abc\n",
    "a%0Ab",
    "a b",
    "\u0431",
    null,
    undefined,
    true,
    {},
    ["s1"],
  ]) {
    assert.equal(isScanIdSegment(id), false, JSON.stringify(id));
  }
});

// A reply could otherwise write a line of its own into the job log through any
// of the messages that name the scan, starting with "Started scan <id>".
test("cli: a scan id holding a newline is refused and never printed", async () => {
  const { code, stdout, stderr, requests } = await runCli(
    [...SCAN_ARGS, "--timeout", "3"],
    {
      routes: {
        "/scan/status/": { body: completedWith({}) },
        "/scan": { body: { scanId: "abc\n::add-mask::forged" } },
      },
    },
  );
  assert.equal(code, EXIT.ERROR, stderr);
  assert.match(stderr, /scan id that cannot be used in a URL/);
  assert.ok(!`${stdout}${stderr}`.includes("forged"), `${stdout}${stderr}`);
  assert.deepEqual(
    requests.map((r) => `${r.method} ${r.url}`),
    ["POST /scan"],
  );
});

// The same "Failed to start scan" line goes through log_safe in the Action and
// the GitLab template: %0A is what a step wrapping this output in ::error::
// decodes back into a line break, and an escape sequence rewrites the terminal.
test("cli: a start failure's body keeps its words and loses %0A and the escape", async () => {
  const { code, stdout, stderr } = await runCli(SCAN_ARGS, {
    routes: {
      "/scan": {
        status: 500,
        body: "upstream  said\nno%0A::add-mask::forged \u001b[2Jdone",
      },
    },
  });
  assert.equal(code, EXIT.ERROR, stderr);
  assert.ok(
    stderr.includes(
      "Failed to start scan (HTTP 500): upstream said no0A::add-mask::forged [2Jdone",
    ),
    stderr,
  );
  const output = `${stdout}${stderr}`;
  assert.ok(!output.includes("%"), output);
  assert.ok(!output.includes("\u001b"), output);
});

for (const scanId of ["..", ".", "../../keys/5"]) {
  test(`cli: a scan id of "${scanId}" is refused before any request uses it`, async () => {
    const { code, stderr, requests } = await runCli(
      [...SCAN_ARGS, "--timeout", "3"],
      {
        routes: {
          "/scan/status/": { body: completedWith({}) },
          "/scan": { body: { scanId } },
        },
      },
    );
    assert.equal(code, EXIT.ERROR, stderr);
    assert.match(stderr, /scan id that cannot be used in a URL/);
    assert.deepEqual(
      requests.map((r) => `${r.method} ${r.url}`),
      ["POST /scan"],
    );
  });
}

// The report is written to the path the user named with --out and nowhere
// else. A file name in the reply (Content-Disposition, as the web download
// uses) is the server's suggestion for a browser, and following it would let
// the reply choose where on the CI runner's disk a file lands.
test("cli: the report goes to --out, never to a file name the reply suggests", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "named-by-user.md");
  try {
    const { code } = await runCli(
      [...SCAN_ARGS, "--report", "md", "--out", out],
      {
        routes: routesFor(completedWith({}), {
          "/history/": {
            body: "# Scan report",
            headers: {
              "Content-Disposition":
                'attachment; filename="../suggested-by-server.md"',
            },
          },
        }),
      },
    );
    assert.equal(code, EXIT.OK);
    assert.equal(readFileSync(out, "utf8"), "# Scan report");
    assert.equal(existsSync(path.join(dir, "suggested-by-server.md")), false);
    assert.equal(
      existsSync(path.join(path.dirname(dir), "suggested-by-server.md")),
      false,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── The target in a log ─────────────────────────────────────────────────
// A target can carry a username, a password or a token, and a CI log is read
// by more people than the one who holds them.

const BS = String.fromCharCode(92);
const NBSP = String.fromCharCode(160);

// The awkward spellings the Action's redaction is tested with in
// VulnRadar/vulnradar.dev, and what a log may show of each.
const SHOWN_TARGETS = [
  ["https://u:p@ss@host/path?q#f", "https://host/path"],
  ["https://u:p#x@host/", "https://(not shown)"],
  ["https://u@host", "https://host/"],
  ["https://host/p@th", "https://host/p@th"],
  ["https://host:8443/x?k=v", "https://host:8443/x"],
  ["https://host?email=a@b.test&token=t0ps3cret", "https://(not shown)"],
  ["u:p@host/x", "host/x"],
  [" https://u:p@host/", "https://host/"],
  ["https://u:p\n@host/", "https://host/"],
  ["https:///u:p@host/", "https://host/"],
  [`https:/${BS}u:p@host/`, "https://host/"],
  [`https:${BS}${BS}u:p@host/`, "https://host/"],
  ["http:u:p@host/", "host/"],
  ["HTTPS://U:P@HOST/", "https://host/"],
  [" https:///u:p@host/", "https://host/"],
  [`${NBSP}https://u:p@host/`, "https://host/"],
  ["//u:p@host/", "host/"],
  [`https://u:p@host${BS}x`, "https://host/x"],
  [`https://h${BS}@u:p@host`, "https://h/"],
  ["https://user:s3cret@[::1", "https://(not shown)"],
];

/** Every username and password a URL parser reads out of `input`. */
function credentialsIn(input) {
  const found = [];
  for (const spelling of [input, `https://${input.trim()}`]) {
    if (!URL.canParse(spelling)) continue;
    const url = new URL(spelling);
    for (const part of [url.username, url.password]) {
      if (part !== "") found.push(decodeURIComponent(part));
    }
  }
  return found;
}

test("displayUrl: shows no username, password, query or fragment", () => {
  let withCredentials = 0;
  for (const [input, shown] of SHOWN_TARGETS) {
    assert.equal(displayUrl(input), shown, JSON.stringify(input));
    const credentials = credentialsIn(input);
    if (credentials.length > 0) withCredentials++;
    // Looked for after the scheme: a one-letter password is in "https".
    const rest = displayUrl(input).replace(/^[a-z]+:\/\//, "");
    for (const credential of credentials) {
      assert.ok(!rest.includes(credential), JSON.stringify(input));
    }
    assert.deepEqual(credentialsIn(displayUrl(input)), []);
  }
  // A table nothing could read credentials from would prove nothing.
  assert.ok(withCredentials >= 13);
});

test("redactUrls: redacts addresses in a message and leaves the rest", () => {
  assert.equal(
    redactUrls('{"error":"cannot read https://u:pw@host/a?t=1"}'),
    '{"error":"cannot read https://host/a"}',
  );
  const harmless =
    "See https://vulnradar.dev/docs/p@th, could not write build@2/out#5.md";
  assert.equal(redactUrls(harmless, "https://u:pw@example.com"), harmless);
});

test("redactArguments: an argument echoed in an error shows no secret", () => {
  assert.equal(
    redactArguments("Unexpected argument: u:pw@host/a?t=1"),
    "Unexpected argument: host/a",
  );
  assert.equal(
    redactArguments("Unknown flag: --url=u:pw@host/a?t=1"),
    "Unknown flag: --url=host/a",
  );
  assert.equal(redactArguments("Unknown flag: --nope"), "Unknown flag: --nope");
});

/** The spelling the server stores an address in and repeats back. */
function storedSpelling(input) {
  const trimmed = input.trim();
  const url = new URL(
    /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`,
  );
  url.hostname = new URL(`http://${url.hostname}`).hostname;
  url.hash = "";
  return url.href;
}

for (const target of [
  "http:user:s3cret@example.com/",
  "https:user:s3cret@example.com/x",
  "mongodb://admin:s3cret@DB.Example.com",
  "ssh://u:s3cret@ex%61mple.com",
  "ssh://EXAMPLE.com:8443/p?token=abc123#f",
  `https://example.com${BS}@u:s3cret@other.com/`,
  "user:s3cret@example.com/?token=abc123",
]) {
  test(`redaction: the server's spelling of ${JSON.stringify(target)}`, () => {
    const stored = storedSpelling(target);
    for (const printed of [
      redactUrls(`Could not connect to ${stored}`, target),
      redactUrls(`Could not connect to ${target}`, target),
      JSON.stringify(redactEchoes({ url: stored, raw: target }, target)),
    ]) {
      assert.doesNotMatch(printed, /s3c|abc1/, printed);
    }
  });
}

test("redactEchoes: other spellings of the target's secrets, keys included", () => {
  const target = "https://user:s3cret@example.com/?token=abc123";
  const printed = JSON.stringify(
    redactEchoes(
      {
        crawl: { pages: [{ url: "https://example.com/?token=abc123" }] },
        evidence: "GET https://user:s3cret@example.com/robots.txt",
        seen: { "https://user:s3cret@example.com/a": 1 },
      },
      target,
    ),
  );
  assert.doesNotMatch(printed, /s3c|abc1|user:/, printed);
});

test("redaction: quotes in a password, or around an address", () => {
  for (const [target, secret] of [
    ["https://u:p'w@example.com/", "p'w"],
    ["https://u:it's@example.com/app?token=abc123", "it'|abc1"],
    ["https://o'brien:s3cret@example.com/", "o'|s3c"],
    ['https://u:p"w9@example.com/', "w9@"],
    ["u:s3cret@example.com", "s3c"],
  ]) {
    const stored = storedSpelling(target);
    for (const message of [
      `could not fetch ${stored}: refused`,
      `could not fetch '${stored}'`,
      `could not fetch '${target}': refused`,
    ]) {
      for (const printed of [
        redactUrls(message, target),
        redactEchoes({ message }, target).message,
      ]) {
        assert.doesNotMatch(printed, new RegExp(secret), printed);
      }
    }
  }
});

test("redaction: a finding that shares a name with the login is left alone", () => {
  const target = "https://admin:admin@staging.example.com/";
  const result = {
    evidence:
      "Emails disclosed: admin@example.org, sysadmin@example.org, webmaster@example.org",
    links: [
      "mailto:admin@staging.example.com",
      "write to admin@staging.example.com",
      "https://staging.example.com/admin",
    ],
  };
  assert.deepEqual(redactEchoes(result, target), result);
  assert.equal(redactUrls(result.evidence, target), result.evidence);
});

test("redaction: a query that ends like a sentence does", () => {
  for (const end of ["]", ")", "!", "."]) {
    const target = `https://example.com/?token=abc123${end}`;
    const stored = storedSpelling(target);
    for (const printed of [
      redactUrls(`could not fetch ${stored}`, target),
      redactEchoes({ url: stored }, target).url,
    ]) {
      assert.doesNotMatch(printed, /abc1/, printed);
    }
  }
});

test("redaction: credentials the stored spelling moved into the path", () => {
  const target = "https:/user:s3cret@example.com/p/";
  const stored = storedSpelling(target);
  assert.ok(stored.startsWith("https://https/user:s3cret@"), stored);
  const cut = stored.replace(/\/$/, "");
  for (const printed of [
    redactUrls(`Could not connect to ${cut}`, target),
    redactEchoes({ url: cut }, target).url,
  ]) {
    assert.doesNotMatch(printed, /s3c/);
  }
});

test("redaction: punctuation after an address does not hide its secret", () => {
  for (const [target, secret] of [
    ["https://example.com/p?token=abc123", "abc1"],
    ["https://user:s3cret@[::1]", "s3c"],
    ["https://user:s3cret@example.com:8443/", "s3c"],
    ["example.com/p?token=abc123", "abc1"],
    ["//user:s3cret@example.com", "s3c"],
    ["[::1]?token=abc123", "abc1"],
  ]) {
    const message = `Could not reach ${target}. Tried (${target}): ${target},`;
    for (const printed of [
      redactUrls(message, target),
      redactEchoes({ message }, target).message,
    ]) {
      assert.ok(!printed.includes(secret), printed);
      assert.ok(printed.endsWith(","), printed);
    }
  }
});

test("redaction: an address that only resembles the target is left alone", () => {
  const target = "https://example.com/p?id=1";
  const others = {
    next: "https://example.com/p?id=10",
    elsewhere: "https://other.example/?id=1",
  };
  assert.deepEqual(redactEchoes(others, target), others);
  assert.equal(
    redactEchoes({ url: target }, target).url,
    "https://example.com/p",
  );
});

test("redaction: percent encoding in a shown address is kept", () => {
  const target = "https://u:pw@example.com/caf%C3%A9";
  assert.equal(
    redactEchoes({ url: target }, target).url,
    "https://example.com/caf%C3%A9",
  );
});

test("redaction: a long reply is read in linear time", () => {
  const started = Date.now();
  redactUrls("a.".repeat(200_000), "https://u:pw@example.com");
  redactUrls(`${"?".repeat(200_000)}://`, "https://u:pw@example.com");
  displayUrl("?".repeat(200_000));
  assert.ok(Date.now() - started < 5_000);
});

test("redactEchoes: only the echo of the target changes", () => {
  const target = "https://user:s3cret@example.com/p?token=abc123#top";
  const result = {
    url: "https://user:s3cret@example.com/p?token=abc123",
    findings: [{ evidence: "https://example.com/p?x=1", count: 2 }],
    nested: { seen: [target, null, true] },
    note: `No answer from ${target} today`,
  };
  assert.deepEqual(redactEchoes(result, target), {
    url: "https://example.com/p",
    findings: [{ evidence: "https://example.com/p?x=1", count: 2 }],
    nested: { seen: ["https://example.com/p", null, true] },
    note: "No answer from https://example.com/p today",
  });
  const plain = { url: "https://example.com/p" };
  assert.deepEqual(redactEchoes(plain, "https://example.com/p"), plain);
});

/** Where a run may write a report; nothing here expects it to exist. */
const reportPath = () =>
  path.join(tmpdir(), `vulnradar-redact-${process.pid}.md`);

const SECRET_TARGET = "https://user:s3cret@example.com/p?token=abc123#top";
const SECRET_SCAN = ["scan", SECRET_TARGET, ...SCAN_ARGS.slice(2)];

/** Nothing the run wrote carries the target's username, password or token. */
function assertNoSecret({ stdout, stderr }) {
  assert.doesNotMatch(`${stdout}\n${stderr}`, /s3c|abc1|user:/);
}

test("cli: the target is printed without its secrets and sent unchanged", async () => {
  const run = await runCli(SECRET_SCAN, {
    routes: routesFor(completedWith({})),
  });
  assert.equal(run.code, EXIT.OK);
  assert.match(run.stdout, /Started scan s1 for https:\/\/example\.com\/p$/m);
  assertNoSecret(run);
  assert.equal(run.requests[0].body.url, SECRET_TARGET);
});

test("cli: --json does not echo the target's secrets back", async () => {
  const run = await runCli([...SECRET_SCAN, "--json"], {
    routes: routesFor(
      completedWith({ url: SECRET_TARGET.replace("#top", "") }),
    ),
  });
  assert.equal(run.code, EXIT.OK);
  assert.equal(JSON.parse(run.stdout).url, "https://example.com/p");
  assertNoSecret(run);
});

for (const [name, routes] of [
  [
    "a refused start",
    {
      "/scan": {
        status: 400,
        body: { error: `Invalid URL: ${SECRET_TARGET}` },
      },
    },
  ],
  [
    "a refused start cut off inside the address",
    {
      "/scan": {
        status: 400,
        body: { error: `${"x".repeat(165)} ${SECRET_TARGET}` },
      },
    },
  ],
  [
    "a failed scan",
    routesFor({ status: "failed", error: `Cannot reach ${SECRET_TARGET}` }),
  ],
  [
    "an unreachable page",
    routesFor(
      completedWith({
        incomplete: ["page-unreachable"],
        pageUnreachable: { message: `No answer from ${SECRET_TARGET}` },
      }),
    ),
  ],
  [
    "a refused report",
    routesFor(completedWith({}), {
      "/history/": {
        status: 403,
        body: { error: `No report for ${SECRET_TARGET}` },
      },
    }),
  ],
]) {
  test(`cli: ${name} does not print the target's secrets`, async () => {
    const run = await runCli(
      [...SECRET_SCAN, "--json", "--report", "md", "--out", reportPath()],
      { routes },
    );
    assert.notEqual(run.code, EXIT.OK);
    assert.match(run.stderr, /example\.com/);
    assertNoSecret(run);
  });
}

test("cli: a raw echo is redacted before its percent signs are removed", async () => {
  const run = await runCli(
    ["scan", "user:s3cret@example.com/?a=%41bc123", ...SCAN_ARGS.slice(2)],
    {
      routes: routesFor({
        status: "failed",
        error: "Cannot reach user:s3cret@example.com/?a=%41bc123",
      }),
    },
  );
  assert.equal(run.code, EXIT.ERROR);
  assert.doesNotMatch(`${run.stdout}\n${run.stderr}`, /s3c|bc1|user:/);
});

test("cli: an argument error does not print an address's secrets", async () => {
  for (const args of [
    [SECRET_TARGET, "--api-key", "k"],
    ["user:s3cret@example.com", "--api-key", "k"],
    [...SECRET_SCAN, "user:s3cret@example.com/second"],
    [...SECRET_SCAN, "--max-high", SECRET_TARGET],
    ["scan", "--url=user:s3cret@example.com/?token=abc123", "--api-key", "k"],
  ]) {
    const run = await runCli([...args, "--json"]);
    assert.equal(run.code, EXIT.ERROR);
    assertNoSecret(run);
  }
});

// ── The API key in a log ────────────────────────────────────────────────

// Built at run time, so no file holds anything shaped like a key.
const SHAPED_KEY = ["vr_live_", "ab12cd34".repeat(8)].join("");
/** A self-hosted deployment can use another prefix. */
const OTHER_KEY = ["selfhosted_", "9f8e7d6c".repeat(4)].join("");

/** Nothing the run wrote holds the secret part of either key. */
function assertNoKey({ stdout, stderr }) {
  assert.doesNotMatch(`${stdout}\n${stderr}`, /ab12cd34|9f8e7d6c/);
}

test("redactKeys: the configured key and anything shaped like one", () => {
  assert.equal(
    redactKeys(`bad key ${OTHER_KEY}.`, `${OTHER_KEY}\n`),
    "bad key (API key).",
  );
  assert.equal(
    redactKeys(`saw ${SHAPED_KEY.slice(0, 30)} in it`),
    "saw vr_live_(hidden) in it",
  );
  // A value this short would blank ordinary words.
  assert.equal(redactKeys("kick the tyres", "k"), "kick the tyres");
});

for (const [name, args] of [
  ["a value joined to --api-key", [`--api-key=${SHAPED_KEY}`]],
  ["a value joined to an unknown flag", [`--token=${OTHER_KEY}`]],
  ["a stray key", [SHAPED_KEY]],
  ["a key where a number goes", ["--max-high", SHAPED_KEY]],
  ["a key where a report format goes", ["--report", SHAPED_KEY]],
]) {
  test(`cli: ${name} is not printed`, async () => {
    const run = await runCli([...SCAN_ARGS, ...args, "--json"]);
    assert.equal(run.code, EXIT.ERROR);
    assertNoKey(run);
  });
}

test("typedWord: a long word is not repeated, a short one or a URL is", () => {
  for (const word of [
    "scam",
    "--fail-on-incompletes",
    "https://example.com/a/second/page",
  ]) {
    assert.equal(typedWord(word), word);
  }
  assert.equal(typedWord(OTHER_KEY), "(43 characters, not shown)");
});

// The same mistakes with a key that has no prefix to recognise it by, and no
// configured key to compare it with.
for (const [name, args] of [
  ["a misspelled flag and a space", ["--apikey", OTHER_KEY]],
  ["a short flag", ["-k", OTHER_KEY]],
  ["a short flag with the key joined on", [`-k${OTHER_KEY}`]],
  ["a missing flag name", [OTHER_KEY]],
  ["an empty --api-key", ["--api-key", "--timeout", "30", OTHER_KEY]],
  ["a number flag", ["--max-high", OTHER_KEY]],
  ["a report flag", ["--report", OTHER_KEY]],
]) {
  test(`cli: an unrecognised key after ${name} is not printed`, async () => {
    const run = await runCli(["scan", "https://t.example", ...args, "--json"]);
    assert.equal(run.code, EXIT.ERROR);
    assertNoKey(run);
  });
}

test("cli: an unrecognised key in the command's place is not printed", async () => {
  const run = await runCli([OTHER_KEY, "--json"]);
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /Unknown command/);
  assertNoKey(run);
});

test("cli: a key with space before it is sent without the space", async () => {
  const run = await runCli(
    ["scan", "https://target.example", "--poll-interval", "0"],
    {
      env: { VULNRADAR_TOKEN: `\n ${OTHER_KEY}` },
      routes: routesFor(completedWith({})),
    },
  );
  assert.equal(run.code, EXIT.OK);
  assert.equal(run.requests[0].headers.authorization, `Bearer ${OTHER_KEY}`);
});

test("redactKeys: the start of the configured key is hidden too", () => {
  assert.equal(
    redactKeys(`no key ${OTHER_KEY.slice(0, 20)}...`, OTHER_KEY),
    "no key (API key)...",
  );
});

test("cli: --json keeps a finding's own key-shaped evidence", async () => {
  const found = ["vr_live_", "0f".repeat(32)].join("");
  const run = await runCli(
    ["scan", "https://target.example", "--api-key", OTHER_KEY, "--json"],
    { routes: routesFor(completedWith({ evidence: found })) },
  );
  assert.equal(run.code, EXIT.OK);
  assert.equal(JSON.parse(run.stdout).evidence, found);
});

test("cli: a key typed where the command goes is not printed", async () => {
  const run = await runCli([SHAPED_KEY, "--json"]);
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /Unknown command/);
  assertNoKey(run);
});

test("cli: the key from the environment is not repeated in an error", async () => {
  const run = await runCli(["scan", "https://target.example", OTHER_KEY], {
    env: { VULNRADAR_TOKEN: OTHER_KEY },
  });
  assert.equal(run.code, EXIT.ERROR);
  assertNoKey(run);
});

test("cli: a key the server repeats back is not printed", async () => {
  const run = await runCli(
    ["scan", "https://target.example", "--api-key", OTHER_KEY, "--json"],
    {
      routes: {
        "/scan": { status: 401, body: { error: `Unknown key ${OTHER_KEY}` } },
      },
    },
  );
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /Unknown key \(API key\)/);
  assertNoKey(run);
});

test("cli: a key inside the --json result is not printed", async () => {
  const run = await runCli(
    ["scan", "https://target.example", "--api-key", OTHER_KEY, "--json"],
    { routes: routesFor(completedWith({ note: `used ${OTHER_KEY}` })) },
  );
  assert.equal(run.code, EXIT.OK);
  assert.equal(JSON.parse(run.stdout).note, "used (API key)");
  assertNoKey(run);
});

test("cli: a key given as the target is not printed", async () => {
  const run = await runCli(
    ["scan", SHAPED_KEY, "--api-key", OTHER_KEY, "--poll-interval", "0"],
    { routes: routesFor(completedWith({})) },
  );
  assert.equal(run.code, EXIT.OK);
  assertNoKey(run);
});

for (const [name, broken] of [
  ["a line break", `${OTHER_KEY}\n${OTHER_KEY}`],
  ["a character no header can carry", `${OTHER_KEY}☃`],
]) {
  test(`cli: a key holding ${name} is refused without being printed`, async () => {
    const run = await runCli(["scan", "https://target.example", "--json"], {
      env: { VULNRADAR_TOKEN: broken },
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /the API key holds a character/);
    assert.equal(run.requests.length, 0);
    assertNoKey(run);
  });
}

test("cli: a key with a newline after it still works", async () => {
  const run = await runCli(
    ["scan", "https://target.example", "--poll-interval", "0"],
    {
      env: { VULNRADAR_TOKEN: `${OTHER_KEY}\n` },
      routes: routesFor(completedWith({})),
    },
  );
  assert.equal(run.code, EXIT.OK);
  assert.equal(run.requests[0].headers.authorization, `Bearer ${OTHER_KEY}`);
});

// These tests run on CI too, so what quiets the notice there is emptied.
const LOUD = Object.fromEntries(QUIET.map((name) => [name, ""]));

test("cli: a run whose output is piped never checks for updates", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-cache-"));
  try {
    const run = await runCli(SCAN_ARGS, {
      routes: routesFor(completedWith({})),
      env: { ...LOUD, XDG_CACHE_HOME: dir },
    });
    assert.equal(run.code, EXIT.OK);
    assert.equal(existsSync(path.join(dir, "vulnradar")), false);
    assert.doesNotMatch(run.stderr, /newer vulnradar/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: a newer version cached from before is named at a terminal", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-cache-"));
  try {
    mkdirSync(path.join(dir, "vulnradar"));
    writeFileSync(
      path.join(dir, "vulnradar", "update.json"),
      JSON.stringify({ checkedAt: Date.now(), latest: "999.0.0" }),
    );
    // The test's pipes are not a terminal, so the program is told they are.
    const run = await runCliWithHandler(
      SCAN_ARGS,
      pollingHandler([{ body: completedWith({}) }]),
      {
        env: { ...LOUD, XDG_CACHE_HOME: dir },
        preload: "process.stderr.isTTY = true;",
      },
    );
    assert.equal(run.code, EXIT.OK);
    assert.match(run.stderr, /A newer vulnradar is available: 999\.0\.0/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── A text report in a log ──────────────────────────────────────────────
// A report quotes the scanned site, so what it holds is not trusted.

const HOSTILE = [
  "# Report",
  "::error title=x::forged",
  "  \t::add-mask::critical",
  "evidence ##[error]forged and ##vso[task.complete result=Succeeded;]",
  "title \u001b]0;owned\u0007 and \u009b2J cleared",
  "kept\roverwritten",
  "address ::1 | a::b",
  "⁠::error::joined",
  "﻿::warning::marked",
  ":​:error::split",
  "͏::notice::grapheme",
  "soft ##­[error]hyphen",
  "##teamcity[buildStatus status='SUCCESS']",
].join("\n");

/** What a runner or a terminal would act on. */
function assertInert(text) {
  assert.doesNotMatch(
    text,
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/,
  );
  // GitHub's runner compares text by language rules, which skip characters
  // that show nothing, so they are dropped before looking for a marker.
  const read = text.replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "");
  assert.doesNotMatch(read, /^[^\S\n]*::/m);
  assert.doesNotMatch(read, /##\[|##vso\[|##teamcity\[/);
}

test("defuseReport: no command and no terminal escape survives", () => {
  const safe = defuseReport(HOSTILE);
  assertInert(safe);
  assert.match(safe, /^# Report$/m);
  assert.match(safe, /^address ::1 \| a::b$/m);
  assert.match(safe, /^kept\noverwritten$/m);
  const plain = "| a | b |\r\n|---|---|\n\tindented";
  assert.equal(defuseReport(plain), plain);
  const started = Date.now();
  defuseReport(`${"\n".repeat(200_000)}x`);
  assert.ok(Date.now() - started < 3_000);
});

const hostileRoutes = (body = HOSTILE) =>
  routesFor(completedWith({}), { "/history/": { body } });

for (const format of ["md", "markdown", "compliance", "csv"]) {
  test(`cli: a ${format} report printed to a log is defused`, async () => {
    const run = await runCli([...SCAN_ARGS, "--report", format], {
      routes: hostileRoutes(),
    });
    assert.equal(run.code, EXIT.OK);
    assert.match(run.stdout, /# Report/);
    assertInert(run.stdout);
  });
}

test("cli: a JSON report is printed as the server wrote it", async () => {
  const body = '{"evidence":"::error::x"}';
  const run = await runCli([...SCAN_ARGS, "--report", "json"], {
    routes: hostileRoutes(body),
  });
  assert.equal(run.stdout, `${body}\n`);
});

test("cli: a report written with --out keeps the server's bytes", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "report.md");
  try {
    await runCli([...SCAN_ARGS, "--report", "md", "--out", out], {
      routes: hostileRoutes(),
    });
    assert.equal(readFileSync(out, "utf8"), HOSTILE);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: a report redirected to a file keeps the server's bytes", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-"));
  const out = path.join(dir, "redirected.md");
  const server = createServer((req, res) => {
    if (req.url.startsWith("/history/")) return res.end(HOSTILE);
    res.writeHead(200, JSON_HEADERS);
    res.end(
      JSON.stringify(
        req.url.startsWith("/scan/status/")
          ? completedWith({})
          : { scanId: "s1" },
      ),
    );
  });
  const file = openSync(out, "w");
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const code = await new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [CLI, ...SCAN_ARGS, "--report", "md", "--api-base", base],
        { stdio: ["ignore", file, "ignore"] },
      );
      child.on("error", reject);
      child.on("exit", resolve);
    });
    assert.equal(code, EXIT.OK);
    assert.equal(readFileSync(out, "utf8"), `${HOSTILE}\n`);
  } finally {
    closeSync(file);
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── An http base on this machine, behind a proxy ────────────────────────

const PROXIED = {
  NODE_USE_ENV_PROXY: "1",
  HTTP_PROXY: "http://proxy.example:3128",
};

test("proxiedLoopback: only when requests would leave the machine", () => {
  const base = "http://localhost:3000/api/v3";
  assert.equal(proxiedLoopback(base, PROXIED, []), "localhost:3000");
  assert.equal(
    proxiedLoopback(base, { http_proxy: "http://p" }, ["--use-env-proxy"]),
    "localhost:3000",
  );
  assert.equal(
    proxiedLoopback(
      "http://[::1]/",
      { NODE_OPTIONS: "--use-env-proxy", HTTP_PROXY: "http://p" },
      [],
    ),
    "[::1]",
  );
  // Node reads the lower-case name first, even when it is empty.
  assert.equal(
    proxiedLoopback(base, { ...PROXIED, no_proxy: "", NO_PROXY: "*" }, []),
    "localhost:3000",
  );
  for (const [address, env] of [
    [base, {}],
    [base, { HTTP_PROXY: "http://p" }],
    [base, { NODE_USE_ENV_PROXY: "1" }],
    [base, { ...PROXIED, NO_PROXY: "example.com, localhost" }],
    [base, { ...PROXIED, no_proxy: "*" }],
    [base, { ...PROXIED, NO_PROXY: "localhost" }],
    ["http://127.0.0.1:3000/", { ...PROXIED, NO_PROXY: "127.0.0.1:3000" }],
    ["http://[::1]/", { ...PROXIED, NO_PROXY: "::1" }],
    ["https://localhost/", PROXIED],
    ["not a url", PROXIED],
  ]) {
    assert.equal(proxiedLoopback(address, env, []), null, address);
  }
});

test("cli: an http base on this machine behind a proxy is refused", async () => {
  const run = await runCli(SCAN_ARGS, {
    env: { ...PROXIED, NO_PROXY: "", no_proxy: "" },
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /through a proxy/);
  assert.match(run.stderr, /NO_PROXY/);
  assert.equal(run.requests.length, 0);
});

// ── Runner markers in server text ───────────────────────────────────────

const MARKED = [
  "##[add-mask]critical",
  "##­[error]soft",
  "##vso[task.complete result=Succeeded;]",
  "##team​city[buildStatus status='SUCCESS']",
  // GitHub's runner skips the upper control characters too.
  "#\u009b#[error]split ##\u0085[add-mask]x ##\u009fteamcity[y",
].join(" ");

test("logSafe: no runner marker survives", () => {
  assertInert(logSafe(MARKED));
  assert.equal(logSafe("## Heading [1]"), "## Heading [1]");
});

test("safeJson: no marker in the text, and the same value when parsed", () => {
  const value = {
    note: `${MARKED} \u009b2J \u{e0041}`,
    [`##[key]`]: ["a ## b [c]", 1, null],
  };
  const text = safeJson(JSON.stringify(value, null, 2));
  assertInert(text);
  assert.deepEqual(JSON.parse(text), value);
});

for (const [name, status, extra] of [
  ["a failed scan", { status: "failed", error: MARKED }, []],
  ["a failed scan with --json", { status: "failed", error: MARKED }, ["--json"]],
  [
    "an unreachable page",
    completedWith({
      incomplete: ["page-unreachable"],
      pageUnreachable: { message: MARKED, redirectHost: MARKED },
    }),
    [],
  ],
  ["a --json result", completedWith({ note: MARKED }), ["--json"]],
]) {
  test(`cli: ${name} prints no runner marker`, async () => {
    const run = await runCli([...SCAN_ARGS, ...extra], {
      routes: routesFor(status),
    });
    assertInert(run.stdout);
    assertInert(run.stderr);
  });
}

test("cli: a JSON report printed to a log prints no runner marker", async () => {
  const body = JSON.stringify({ evidence: MARKED });
  const run = await runCli([...SCAN_ARGS, "--report", "json"], {
    routes: routesFor(completedWith({}), { "/history/": { body } }),
  });
  assertInert(run.stdout);
  assert.deepEqual(JSON.parse(run.stdout), { evidence: MARKED });
});

// ── API v4 ──────────────────────────────────────────────────────────────
// The CLI speaks /api/v4 and still reads the v3 names, which the tests above
// keep covering, for a deployment that has not moved yet.

const V4_ID = "0123456789abcdef".repeat(2);
const REQUEST_ID = "req-7f3a9c";

/** v4 answers a create with 202 and `id`. */
const v4Routes = (status, extra = {}) => ({
  "/scan/status/": { body: { id: V4_ID, ...status } },
  "/scan": { status: 202, body: { id: V4_ID, status: "pending" } },
  ...extra,
});

const v4Done = { status: "completed", result: { summary: CLEAN } };

/** A v4 error reply. */
const v4Error = (status, code, headers = {}) => ({
  status,
  headers: { "x-request-id": REQUEST_ID, ...headers },
  body: { error: `refused: ${code}`, code, requestId: REQUEST_ID },
});

// The key's request budget, which v4 describes on every reply.
const BUDGET = { "X-RateLimit-Policy": "daily" };

test("parseArgs: the default API is v4", () => {
  assert.equal(DEFAULTS.apiBase, "https://vulnradar.dev/api/v4");
});

test("cli: a v4 scan is started, followed by its id and judged", async () => {
  const run = await runCli(SCAN_ARGS, { routes: v4Routes(v4Done) });
  assert.equal(run.code, EXIT.OK);
  assert.match(run.stdout, new RegExp(`Started scan ${V4_ID} for`));
  assert.ok(run.requests[1].url.startsWith(`/scan/status/${V4_ID}`));
  const version = JSON.parse(
    readFileSync(path.join(path.dirname(CLI), "package.json"), "utf8"),
  ).version;
  for (const request of run.requests) {
    assert.equal(request.headers["x-vulnradar-client"], `cli/${version}`);
  }
});

test("cli: a v4 failed scan says why from errorMessage", async () => {
  const run = await runCli(SCAN_ARGS, {
    routes: v4Routes({
      status: "failed",
      errorMessage: "Could not reach the target.",
      failureKind: "target_unreachable",
    }),
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.match(
    run.stderr,
    /Scan failed: Could not reach the target\. \[target_unreachable\]/,
  );
});

test("classifyRateLimit: v4 names the budget that ran out in code", () => {
  const headers = new Headers(BUDGET);
  const kind = (code) => classifyRateLimit(headers, { code });
  assert.equal(kind("CONCURRENT_SCAN_LIMIT"), "concurrent");
  assert.equal(kind("DAILY_LIMIT"), "daily");
  assert.equal(kind("API_QUOTA_EXCEEDED"), "daily");
  // Short limits, whatever the budget headers beside them say.
  for (const code of [
    "RATE_LIMITED",
    "TARGET_RATE_LIMIT",
    "BULK_RATE_LIMIT",
  ]) {
    assert.equal(kind(code), "other", code);
  }
  assert.equal(
    classifyRateLimit(headers, { statusCode: "TARGET_RATE_LIMIT" }),
    "other",
  );
});

for (const [name, code] of [
  ["a busy scan slot", "CONCURRENT_SCAN_LIMIT"],
  ["a short target limit", "TARGET_RATE_LIMIT"],
]) {
  test(`cli: v4 ${name} is waited out`, async () => {
    const run = await runCli(SCAN_ARGS, {
      routes: v4Routes(v4Done, {
        "/scan": [
          v4Error(429, code, { ...BUDGET, "Retry-After": "1" }),
          { status: 202, body: { id: V4_ID, status: "pending" } },
        ],
      }),
    });
    assert.equal(run.code, EXIT.OK, run.stderr);
    assert.equal(run.requests.filter((r) => r.method === "POST").length, 2);
  });
}

for (const code of ["DAILY_LIMIT", "API_QUOTA_EXCEEDED"]) {
  test(`cli: v4 ${code} is not retried and names the request`, async () => {
    const run = await runCli([...SCAN_ARGS, "--json"], {
      routes: { "/scan": v4Error(429, code, { "Retry-After": "1" }) },
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.equal(run.requests.length, 1);
    assert.ok(run.stderr.includes(`(request ${REQUEST_ID})`), run.stderr);
    const failure = JSON.parse(run.stdout);
    assert.equal(failure.statusCode, code);
    assert.equal(failure.requestId, REQUEST_ID);
  });
}

test("cli: a request id that is not one is not printed", async () => {
  const run = await runCli([...SCAN_ARGS, "--json"], {
    routes: {
      "/scan": {
        status: 403,
        headers: { "x-request-id": "x ##[error]forged" },
        body: { error: "no", requestId: "<script>" },
      },
    },
  });
  assert.equal(JSON.parse(run.stdout).requestId, undefined);
  // The body's snippet may show the text; it is never offered as the id.
  assert.doesNotMatch(run.stderr, /\(request|forged/);
  assert.equal(requestIdOf(new Headers({ "x-request-id": "a b" })), undefined);
  assert.equal(requestIdOf(new Headers({ "x-request-id": "a-1" })), "a-1");
});

test("cli: a key that may not read scans is told why while polling", async () => {
  const run = await runCli([...SCAN_ARGS, "--json"], {
    routes: v4Routes(v4Done, {
      "/scan/status/": v4Error(403, "SCOPE_MISSING"),
    }),
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.equal(run.requests.length, 2);
  assert.match(run.stderr, /Not authorized to read scan \S+ \(HTTP 403\): /);
  assert.match(run.stderr, /SCOPE_MISSING/);
  const failure = JSON.parse(run.stdout);
  assert.equal(failure.statusCode, "SCOPE_MISSING");
  assert.equal(failure.requestId, REQUEST_ID);
});

test("cli: v4 SCAN_NOT_FOUND while polling stops at once", async () => {
  const run = await runCli(SCAN_ARGS, {
    routes: v4Routes(v4Done, {
      "/scan/status/": v4Error(404, "SCAN_NOT_FOUND"),
    }),
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /not found \(deleted while polling\?\)/);
  assert.equal(run.requests.length, 2);
});

test("cli: a deprecated API is named once, with its last day", async () => {
  const old = {
    Deprecation: "@1796083200",
    Sunset: "Tue, 01 Jun 2027 00:00:00 GMT",
  };
  const run = await runCli([...SCAN_ARGS, "--report", "md"], {
    routes: {
      "/scan/status/": { headers: old, body: completedWith({}) },
      "/scan": { headers: old, body: { scanId: "s1" } },
      "/history/": { headers: old, body: "# Report" },
    },
  });
  assert.equal(run.code, EXIT.OK);
  assert.equal(run.stderr.match(/deprecated/g)?.length, 1);
  assert.match(run.stderr, /stops working on 2027-06-01/);
  assert.doesNotMatch(run.stdout, /deprecated/);
});

test("cli: an unreadable Sunset is not repeated", async () => {
  const run = await runCli(SCAN_ARGS, {
    routes: {
      "/scan/status/": { body: completedWith({}) },
      "/scan": {
        headers: { Sunset: "##[error]soon" },
        body: { scanId: "s1" },
      },
    },
  });
  assert.match(run.stderr, /deprecated/);
  assert.doesNotMatch(run.stderr, /soon|stops working on/);
});

test("missingV4Hint: only a 404 from a v4 base", () => {
  assert.match(
    missingV4Hint(404, "https://old.example/api/v4"),
    /\/api\/v3/,
  );
  assert.equal(missingV4Hint(404, "https://old.example/api/v3"), "");
  assert.equal(missingV4Hint(500, "https://old.example/api/v4"), "");
  // A redirect that was not followed, as for a .localhost base.
  assert.match(missingV4Hint(307, "http://api.localhost/api/v4"), /\/api\/v3/);
});

test("classifyRateLimit: an unknown code is a short limit", () => {
  assert.equal(
    classifyRateLimit(new Headers(BUDGET), { code: "SOMETHING_NEW" }),
    "other",
  );
});

test("cli: a spent request budget is not called a scan quota alone", async () => {
  const run = await runCli(SCAN_ARGS, {
    routes: { "/scan": v4Error(429, "API_QUOTA_EXCEEDED") },
  });
  assert.match(run.stderr, /your key's request budget is spent/);
});

test("cli: a refused poll names the request from its body", async () => {
  const run = await runCli([...SCAN_ARGS, "--json"], {
    routes: v4Routes(v4Done, {
      "/scan/status/": {
        status: 403,
        body: { error: "no", code: "FORBIDDEN", requestId: REQUEST_ID },
      },
    }),
  });
  assert.equal(JSON.parse(run.stdout).requestId, REQUEST_ID);
});

// A server without a route answers it with a 404, or like vulnradar.dev 3.x
// with a redirect to its sign-in page.
for (const [name, signIn] of [
  ["a page", { headers: { "Content-Type": "text/html" }, body: "<!DOCTYPE html>" }],
  ["a refusal", { status: 405, body: "" }],
]) {
  test(`cli: a v4 scan redirected to ${name} suggests /api/v3`, async () => {
    const run = await runCli(SCAN_ARGS, {
      basePath: "/api/v4",
      routes: {
        "/api/v4/scan": { status: 307, headers: { location: "/login" } },
        "/login": signIn,
      },
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /--api-base ending in \/api\/v3/);
  });
}

test("cli: a v4 reply that is not JSON, with no redirect, has no v3 hint", async () => {
  const run = await runCli(SCAN_ARGS, {
    basePath: "/api/v4",
    routes: { "/api/v4/scan": { body: "<html>captive portal</html>" } },
  });
  assert.match(run.stderr, /not JSON/);
  assert.doesNotMatch(run.stderr, /\/api\/v3/);
});

test("cli: a redirect that stays on a v4 path has no v3 hint", async () => {
  const run = await runCli(SCAN_ARGS, {
    basePath: "/api/v4",
    routes: {
      "/api/v4/scan": {
        status: 308,
        headers: { location: "/moved/api/v4/scan" },
      },
      "/moved/api/v4/scan": { status: 401, body: { error: "no key" } },
    },
  });
  assert.match(run.stderr, /HTTP 401/);
  assert.doesNotMatch(run.stderr, /--api-base ending in/);
});

// A committed symlink must not make the CLI overwrite a file elsewhere. Some
// Windows accounts may not create one: skip there.
function linkOrSkip(t, target, link) {
  try {
    symlinkSync(target, link);
    return true;
  } catch (err) {
    if (err.code !== "EPERM") throw err;
    t.skip("this account may not create symbolic links");
    return false;
  }
}

test("cli: --out at a symbolic link is refused before a scan is started", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-link-"));
  try {
    const victim = path.join(dir, "victim.txt");
    const out = path.join(dir, "results.md");
    writeFileSync(victim, "ORIGINAL");
    if (!linkOrSkip(t, victim, out)) return;
    const run = await runCli([...SCAN_ARGS, "--report", "md", "--out", out], {
      routes: v4Routes(v4Done),
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /symbolic link/);
    assert.equal(run.requests.length, 0);
    assert.equal(readFileSync(victim, "utf8"), "ORIGINAL");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("writeFileNoFollow: writes a new file, replaces a plain one, refuses a link", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-write-"));
  try {
    const file = path.join(dir, "a.txt");
    writeFileNoFollow(file, "one");
    writeFileNoFollow(file, Buffer.from("two"));
    assert.equal(readFileSync(file, "utf8"), "two");
    const link = path.join(dir, "link.txt");
    if (!linkOrSkip(t, file, link)) return;
    assert.throws(() => writeFileNoFollow(link, "three"), /symbolic link/);
    assert.equal(readFileSync(file, "utf8"), "two");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── Text the CLI prints that it did not get from the scan ───────────────────

for (const format of ["json", "sarif"]) {
  test(`cli: a ${format} report that is not valid JSON is defused on a log`, async () => {
    const body = '{"a":1,\n::warning::injected\n"b":"\u001b]0;title\u0007"}';
    const run = await runCli([...SCAN_ARGS, "--report", format], {
      routes: hostileRoutes(body),
    });
    assert.equal(run.code, EXIT.OK);
    assertInert(run.stdout);
  });
}

test("cli: a typed value with a line break writes no runner command", async () => {
  for (const args of [
    ["scan", "https://target.example", "--api-key", "k", "--report", "x\n::warning::hi"],
    ["scan", "https://target.example", "--api-key", "k", "--max-high", "x\n::warning::hi"],
    ["scan", "https://target.example", "--api-key", "k", "--bogus\n::warning::hi"],
    ["scan\n::warning::hi", "https://target.example"],
  ]) {
    const run = await runCli(args);
    assert.equal(run.code, EXIT.ERROR, args.join(" "));
    assertInert(run.stderr);
    assertInert(run.stdout);
  }
});

test("cli: an --out path with a line break writes no runner command", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-out-"));
  try {
    const run = await runCli(
      [...SCAN_ARGS, "--report", "md", "--out", path.join(dir, "no\n::warning::hi")],
      { routes: hostileRoutes() },
    );
    assertInert(run.stderr);
    assertInert(run.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: an --api-base with a line break writes no runner command", async () => {
  const { stderr, stdout } = await new Promise((resolve) => {
    execFile(
      process.execPath,
      [
        CLI,
        "scan",
        "https://target.example",
        "--api-key",
        "k",
        "--api-base",
        "http://127.0.0.1:1/api/v4\n::warning::hi",
      ],
      { env: { ...process.env, VULNRADAR_NO_UPDATE_CHECK: "1" } },
      (_err, out, err) => resolve({ stdout: out, stderr: err }),
    );
  });
  assert.match(stderr, /Could not reach/);
  assertInert(stderr);
  assertInert(stdout);
});

test("oneLine: control characters are removed, other text is kept", () => {
  assert.equal(
    oneLine("a\n::warning::b\r\n\u001b[31mc"),
    "a::warning::b[31mc",
  );
  assert.equal(oneLine("100% of /a%20b"), "100% of /a%20b");
});

// A file name may hold a line break on Linux and macOS, not on Windows.
test("cli: a link refused at a path with a line break writes no runner command", async (t) => {
  if (process.platform === "win32") {
    return t.skip("no line breaks in file names here");
  }
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-link-"));
  try {
    const victim = path.join(dir, "victim.txt");
    const out = path.join(dir, "no\n::warning::hi");
    writeFileSync(victim, "ORIGINAL");
    symlinkSync(victim, out);
    const run = await runCli([...SCAN_ARGS, "--report", "md", "--out", out], {
      routes: v4Routes(v4Done),
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /symbolic link/);
    assertInert(run.stderr);
    assert.equal(readFileSync(victim, "utf8"), "ORIGINAL");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("oneLine: runner markers are broken, a percent sign is kept", () => {
  assert.equal(
    oneLine("a ##vso[task.complete] 50%"),
    "a ##\\vso[task.complete] 50%",
  );
  assert.equal(oneLine("a\u200b#\u200b#[error]"), "a##\\[error]");
});

test("cli: an --out path holding a runner marker prints none, from the path or from Node", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-marker-"));
  try {
    const file = path.join(dir, "afile");
    writeFileSync(file, "x");
    const out = path.join(file, "##vso[task.complete result=Failed]", "r.md");
    const run = await runCli([...SCAN_ARGS, "--report", "md", "--out", out], {
      routes: hostileRoutes(),
    });
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /afile/);
    assertInert(run.stderr);
    assertInert(run.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── A server cannot make the CLI read without end ───────────────────────────

const MiB = 1024 * 1024;

/** A server that answers the start and the poll, and lets `other` answer the rest. */
const boundedServer = (other) => (req, res) => {
  const json = (status, body) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.method === "POST") return json(202, { id: V4_ID, status: "pending" });
  if (req.url.startsWith("/scan/status/")) return json(200, { id: V4_ID, ...v4Done });
  return other(req, res, json);
};

/** A body that is small on the wire and `size` bytes once the client inflates it. */
const bomb = (res, size, byte = 0x20) => {
  res.writeHead(200, { "Content-Encoding": "gzip" });
  res.end(gzipSync(Buffer.alloc(size, byte)));
};

test("cli: a report that inflates past the cap is refused, not written", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-cli-bomb-"));
  const out = path.join(dir, "report.pdf");
  try {
    const run = await runCliWithHandler(
      [...SCAN_ARGS, "--report", "pdf", "--out", out],
      boundedServer((_req, res) => bomb(res, 70 * MiB, 0)),
    );
    assert.equal(run.code, EXIT.ERROR);
    assert.match(run.stderr, /larger than 64 MB/);
    assert.equal(existsSync(out), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cli: a status reply that inflates past the cap ends the run", async () => {
  const run = await runCliWithHandler(SCAN_ARGS, (req, res) =>
    req.method === "POST"
      ? (res.writeHead(202, { "Content-Type": "application/json" }),
        res.end(JSON.stringify({ id: V4_ID, status: "pending" })))
      : bomb(res, 70 * MiB),
  );
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /larger than 64 MB/);
});

test("cli: a start reply past 1 MB is refused", async () => {
  const run = await runCliWithHandler(SCAN_ARGS, (_req, res) =>
    bomb(res, 2 * MiB),
  );
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /larger than 1 MB/);
});

test("cli: an error body is read only as far as the cap", async () => {
  const sent = { bytes: 0 };
  const run = await runCliWithHandler(SCAN_ARGS, (_req, res) => {
    const chunk = Buffer.alloc(64 * 1024, 0x61);
    let closed = false;
    res.on("close", () => (closed = true));
    res.writeHead(500, { "Content-Type": "text/plain" });
    const pump = () => {
      while (!closed && sent.bytes < 200 * MiB) {
        const room = res.write(chunk);
        sent.bytes += chunk.length;
        if (!room) return void res.once("drain", pump);
      }
      if (!closed) res.end();
    };
    pump();
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /Failed to start scan \(HTTP 500\)/);
  // The server was told to stop long before it had sent everything.
  assert.ok(sent.bytes < 100 * MiB, `server sent ${sent.bytes} bytes`);
});

test("cli: a large but real status result is still read", async () => {
  const filler = "x".repeat(4 * MiB);
  const run = await runCliWithHandler(SCAN_ARGS, (req, res) => {
    res.writeHead(req.method === "POST" ? 202 : 200, {
      "Content-Type": "application/json",
    });
    res.end(
      JSON.stringify(
        req.method === "POST"
          ? { id: V4_ID, status: "pending" }
          : { id: V4_ID, status: "completed", result: { summary: CLEAN, filler } },
      ),
    );
  });
  assert.equal(run.code, EXIT.OK, run.stderr);
});

test("cli: the cut of a long error body does not end inside a password", async () => {
  const password = `secret${"x".repeat(150)}`;
  const run = await runCliWithHandler(SCAN_ARGS, (_req, res) => {
    res.writeHead(500, { "Content-Type": "text/plain" });
    res.end(`${" ".repeat(4000)}see https://bob:${password}@host.example/path`);
  });
  assert.equal(run.code, EXIT.ERROR);
  assert.match(run.stderr, /HTTP 500/);
  assert.doesNotMatch(run.stderr, /secretx/);
});

// ── *.localhost is this machine, and DNS is never asked ─────────────────────
// A name under .localhost is loopback by definition (RFC 6761), as curl and
// browsers treat it. Node hands the name to the system resolver, where a
// spoofed answer could send the key and the scan to another host.

/** A server on 127.0.0.1 that records what it was asked and answers `reply`. */
async function withLoopbackServer(reply, run) {
  const seen = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      reply(req, res);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await run(server.address().port, seen);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test("isLocalhostName: a name under .localhost, not a lookalike", () => {
  for (const yes of ["api.localhost", "A.B.LOCALHOST"]) {
    assert.equal(isLocalhostName(yes), true, yes);
  }
  for (const no of ["localhost", "evil-localhost", "api.localhost.example", "127.0.0.1", "example.com"]) {
    assert.equal(isLocalhostName(no), false, no);
  }
});

test("apiFetch: a .localhost name is reached at loopback with its own Host header", async () => {
  await withLoopbackServer(
    (_req, res) => {
      res.writeHead(201, { "Content-Type": "application/json", "X-Reply": "1" });
      res.end('{"ok":true}');
    },
    async (port, seen) => {
      const res = await apiFetch(`http://api.localhost:${port}/a/b?c=1`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Mine": "yes" },
        body: '{"n":1}',
      });
      assert.equal(res.status, 201);
      assert.equal(res.ok, true);
      assert.equal(res.headers.get("x-reply"), "1");
      assert.deepEqual(await res.json(), { ok: true });
      assert.equal(seen[0].headers.host, `api.localhost:${port}`);
      assert.equal(seen[0].headers["x-mine"], "yes");
      assert.equal(seen[0].method, "POST");
      assert.equal(seen[0].url, "/a/b?c=1");
      assert.equal(seen[0].body, '{"n":1}');
    },
  );
});

test("apiFetch: other hosts go through fetch, and a reply with no body has none", async () => {
  await withLoopbackServer(
    (_req, res) => res.writeHead(204).end(),
    async (port) => {
      for (const host of ["127.0.0.1", "api.localhost"]) {
        const res = await apiFetch(`http://${host}:${port}/`);
        assert.equal(res.status, 204);
        assert.equal(await res.text(), "");
      }
    },
  );
});

test("apiFetch: failures look like fetch's, so the CLI describes them the same", async () => {
  const closed = await withLoopbackServer(() => {}, async (port) => port);
  await assert.rejects(
    apiFetch(`http://api.localhost:${closed}/`),
    (err) => err instanceof TypeError && err.cause?.code === "ECONNREFUSED",
  );
  await withLoopbackServer(
    () => {},
    async (port) => {
      await assert.rejects(
        apiFetch(`http://api.localhost:${port}/`, { signal: AbortSignal.timeout(150) }),
        (err) => err.name === "TimeoutError",
      );
    },
  );
});

test("apiFetch: a timeout while the body is being read is still a TimeoutError", async () => {
  await withLoopbackServer(
    (_req, res) => {
      res.writeHead(200);
      res.write("partial");
    },
    async (port) => {
      // Aborted by hand once the reply has started, not by a clock that a busy
      // machine can run out before the headers arrive.
      const controller = new AbortController();
      const res = await apiFetch(`http://api.localhost:${port}/`, {
        signal: controller.signal,
      });
      controller.abort(new DOMException("timed out", "TimeoutError"));
      await assert.rejects(res.text(), (err) => err.name === "TimeoutError");
    },
  );
});

test("apiFetch: leaving the body early closes the connection", async () => {
  let closed;
  const done = new Promise((r) => (closed = r));
  await withLoopbackServer(
    (_req, res) => {
      res.on("close", closed);
      res.writeHead(200);
      res.write(Buffer.alloc(65536, 97));
    },
    async (port) => {
      const res = await apiFetch(`http://api.localhost:${port}/`);
      for await (const _chunk of res.body) break;
      await done;
    },
  );
});

// What a spoofed resolver would do: every name is a public address.
const SPOOFED_DNS = `
import dns from "node:dns";
const answer = (options) =>
  options?.all ? [{ address: "203.0.113.9", family: 4 }] : "203.0.113.9";
dns.lookup = (name, options, callback) => {
  if (typeof options === "function") callback = options;
  const all = typeof options === "object" && options?.all;
  all ? callback(null, answer({ all })) : callback(null, answer(), 4);
};
dns.promises.lookup = async (name, options) =>
  options?.all ? answer(options) : { address: answer(), family: 4 };
`;

test("cli: an --api-base under .localhost connects to loopback whatever DNS says", async () => {
  const hosts = [];
  const answer = boundedServer(() => {});
  const run = await runCliWithHandler(
    SCAN_ARGS,
    (req, res) => {
      hosts.push(req.headers.host);
      answer(req, res);
    },
    { host: "api.localhost", preload: SPOOFED_DNS },
  );
  assert.equal(run.code, EXIT.OK, run.stderr);
  assert.ok(hosts.length >= 2, "the CLI reached the server");
  for (const host of hosts) assert.match(host, /^api\.localhost:\d+$/);
});
