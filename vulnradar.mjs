#!/usr/bin/env node
// VulnRadar CLI: run a scan and gate on the findings, the same flow as the
// GitHub Action and the GitLab CI template, but from your shell or any CI.
// No dependencies: global fetch is all it needs. Node 22.12 or newer: the
// package.json import below is a stable JSON module from 22.12, and earlier
// 22.x releases print an ExperimentalWarning for it. It used to advertise
// Node 18, which went end of life in April 2025 and is exercised by nothing
// here.

import { fstatSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import pkg from "./package.json" with { type: "json" };
import { updateNotice } from "./notice.mjs";
import { apiFetch } from "./loopback.mjs";
import { refuseSymlink, writeFileNoFollow } from "./write.mjs";
import {
  parseArgs,
  evaluateGate,
  gateCounts,
  hasSummary,
  incompleteOutcome,
  describeNotChecked,
  describeProgress,
  logSafe,
  oneLine,
  displayUrl,
  redactUrls,
  redactArguments,
  redactKeys,
  scanIdOf,
  failureOf,
  errorCode,
  requestIdOf,
  missingV4Hint,
  deprecationNotice,
  defuseReport,
  safeJson,
  typedWord,
  redactEchoes,
  buildScanBody,
  classifyRateLimit,
  createRetryPlan,
  retryAfterSeconds,
  reportRequestUrl,
  cancelScan,
  isScanIdSegment,
  MIN_REQUEST_BUDGET_MS,
  USAGE,
  EXIT,
} from "./lib.mjs";

/**
 * package.json ships with every npm package, so this always resolves. Imported
 * as a module rather than read from disk at run time: the version goes into the
 * User-Agent of every request, and a file read at run time feeding a request
 * header is what code scanning reports as a request built from file data.
 */
const VERSION = pkg.version;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Write to stdout and wait for it to flush, so process.exit cannot cut a report short. */
const writeStdout = (text) =>
  new Promise((resolve) => process.stdout.write(text, () => resolve()));

/**
 * Whether --json was passed, which decides if a failure also writes a JSON
 * document to stdout. Module state because the last-resort handler at the
 * bottom has no access to the parsed options.
 */
let jsonMode = false;

/**
 * Whether stdout is carrying data: the JSON result, or a report with no --out.
 *
 * Progress and summary lines are for a human to read, so when stdout carries
 * data they go to stderr instead. They used to go to stdout unconditionally,
 * wrapping the JSON in a "Started scan ..." line above and a "Scan complete:
 * ..." line below, which made `vulnradar scan <url> --json | jq .` fail on the
 * CLI's only machine-readable output mode, and put two junk lines at the top
 * of `--report sarif > results.sarif`.
 */
let stdoutCarriesData = false;
const say = (msg) =>
  stdoutCarriesData ? console.error(hide(msg)) : console.log(hide(msg));

/**
 * The target and the API key as given. The key is never printed. The target and
 * the server's echoes of it are printed without their username, password, query
 * or fragment.
 */
let target = "";
let apiKey = "";
const hide = (text) =>
  oneLine(redactKeys(redactUrls(text, target), apiKey));

/** Whether stdout was redirected to a file. */
function stdoutIsFile() {
  try {
    return fstatSync(1).isFile();
  } catch {
    return false;
  }
}

/** The result document is on stdout, so a failure must not write a second one. */
let resultPrinted = false;

/** The scan this run started, once there is one, for the failure document. */
let activeScanId = null;

/**
 * The most of a reply the CLI reads: a start or an error is small, a status
 * carries a whole result and a report may be a document. fetch unpacks gzip
 * without a limit, so a few KB on the wire can be hundreds of MB in memory.
 */
const SMALL_BODY_BYTES = 1024 * 1024;
const BIG_BODY_BYTES = 64 * 1024 * 1024;

/**
 * Read a reply body, stopping past `limit` bytes. Leaving the loop cancels the
 * stream, so a server that keeps sending is cut off, not waited for.
 */
async function readBody(res, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body ?? []) {
    size += chunk.length;
    if (size > limit) return { bytes: Buffer.concat(chunks), tooBig: true };
    chunks.push(chunk);
  }
  return { bytes: Buffer.concat(chunks), tooBig: false };
}

/** A body's text, without a leading byte order mark, as res.text() gives it. */
const textOf = (bytes) => new TextDecoder().decode(bytes);

/** How long any single request may take, independent of the overall budget. */
const REQUEST_TIMEOUT_MS = 30_000;

/**
 * How long the one status poll after the deadline may take. Shorter than a
 * normal request so that a server that has stopped answering costs the run
 * seconds past its timeout, not half a minute.
 */
const FINAL_POLL_TIMEOUT_MS = 10_000;

/**
 * How many polls in a row may fail before the run gives up.
 *
 * Not one. A default scan polls roughly sixty times and a crawl closer to two
 * hundred, so treating a single 502 from a proxy as fatal failed builds for
 * scans that were succeeding: the pipeline went red and the result landed in
 * the user's history anyway.
 */
const MAX_CONSECUTIVE_POLL_FAILURES = 5;

/** How many times a report download that failed on the way is asked for again. */
const MAX_REPORT_RETRIES = 2;

/** The overall budget was already spent when a request was about to go out. */
class DeadlineError extends Error {
  // Printed after "Could not reach <endpoint>: ". With no message
  // describeFetchError fell back to String(err), which is just "Error".
  message = "the time allowed by --timeout ran out before the request was sent";
}

/** A failure worth retrying rather than reporting. */
class TransientError extends Error {}

/** A fetch rejection, said in words rather than as a bare TypeError. */
function describeFetchError(err) {
  if (err?.name === "TimeoutError" || err?.name === "AbortError") {
    return "the request timed out";
  }
  if (err instanceof TransientError) return err.message;
  const cause = err?.cause?.code;
  if (cause) return `${cause} (network error)`;
  return err?.message || String(err);
}

/**
 * A couple of lines of a body, flattened, for an error message. The whitespace
 * collapses first so the words stay apart, then logSafe takes the rest of the
 * control characters and the percent signs, as log_safe does for this same
 * line in the Action and the GitLab template.
 */
function snippetOf(text) {
  // Redacted before the cut to 200, which could otherwise end inside a
  // password and leave nothing that marks it as one. Cut to a few KB first, or
  // a huge body costs seconds of redaction for 200 characters. After the
  // whitespace collapses: a cut in the raw text could land inside a password
  // that the collapse then moves into the 200 shown.
  const flat = logSafe(
    hide(text.replace(/\s+/g, " ").trim().slice(0, 4096)),
  );
  return flat.length > 200 ? `${flat.slice(0, 200)}...` : flat;
}

/**
 * A failed response, read once: a snippet for the message, the parsed body
 * when it was JSON, the API's code and the request's id.
 */
async function readErrorBody(res) {
  let text;
  try {
    text = textOf((await readBody(res, SMALL_BODY_BYTES)).bytes);
  } catch {
    return { snippet: "(no body)", json: null };
  }
  const json = jsonOrNull(text);
  return {
    snippet: snippetOf(text),
    json,
    code: errorCode(json),
    requestId: requestIdOf(res.headers, json),
  };
}

/** An error body as JSON, or null when it is anything else. */
function jsonOrNull(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** The request's id as it ends an error message, for a support request. */
const ofRequest = (id) => (id ? ` (request ${id})` : "");

/** A deprecated API is worth one line, not one per reply. */
let deprecationSaid = false;
function noteDeprecation(res) {
  const notice = deprecationSaid ? null : deprecationNotice(res.headers);
  if (notice) {
    deprecationSaid = true;
    console.error(notice);
  }
}

/**
 * Parse a response that is supposed to be JSON.
 *
 * `.json()` on its own reported a captive portal or a WAF challenge page as
 * `Unexpected token '<', "<!doctype "... is not valid JSON`, with no status,
 * no URL and nothing to suggest the server had returned HTML. That is the
 * most likely real-world failure of all, so it gets a real message.
 */
async function readJson(res, target, hint = "") {
  const { bytes, tooBig } = await readBody(res, SMALL_BODY_BYTES);
  if (tooBig) {
    fail(`${target} returned a reply larger than 1 MB, which the CLI does not read.`, {
      status: res.status,
    });
  }
  const text = textOf(bytes);
  try {
    return JSON.parse(text);
  } catch {
    fail(
      `${target} returned HTTP ${res.status} with a body that is not JSON: ${snippetOf(text) || "(empty)"}${hint}`,
      { status: res.status },
    );
  }
}

/**
 * A status poll's body, which has to be a JSON object. Anything else is a
 * transient failure with the same words `readJson` uses, so a proxy's HTML
 * error page is described rather than reported as a parser message.
 */
function parsePollBody(text, status) {
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new TransientError(
      `HTTP ${status} with a body that is not JSON: ${snippetOf(text) || "(empty)"}`,
    );
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new TransientError(
      `HTTP ${status} with a body that is not a JSON object: ${snippetOf(text)}`,
    );
  }
  return body;
}

/**
 * Report a fatal error and exit EXIT.ERROR.
 *
 * In --json mode this writes a JSON document to stdout as well, because the
 * whole point of that mode is a pipeline: `vulnradar scan $URL --json | jq
 * '.summary.critical'` used to get an empty stdin on every failure path, and
 * jq exits 0 on empty input, so without `set -o pipefail` the shell reported
 * the pipeline as passing. The exit code, which is the CLI's entire reason to
 * exist in CI, was being thrown away exactly when it mattered.
 *
 * The document is { ok: false, error, scanId?, status?, statusCode?,
 * requestId?, failureKind? }: `status` is the HTTP status, `statusCode` the
 * API's own string code, `requestId` the refused request's id, `failureKind`
 * why a scan that started then failed. A success
 * writes the raw result, which has no `ok` key, so the exit code is the
 * success signal. Once the result is on stdout nothing more is written there:
 * two documents are not one document.
 */
function fail(text, extra = {}) {
  const message = hide(text);
  if (jsonMode && !resultPrinted) {
    process.stdout.write(
      `${safeJson(
        redactKeys(
          JSON.stringify({
            ok: false,
            error: message,
            ...(activeScanId === null ? {} : { scanId: activeScanId }),
            ...redactEchoes(extra, target),
          }),
          apiKey,
        ),
      )}\n`,
    );
  }
  console.error(message);
  process.exit(EXIT.ERROR);
}

/**
 * Cancel the scan this run started if the run is killed.
 *
 * A pipeline that is cancelled, or times out at the runner, used to leave its
 * scan running and holding the account's only concurrency slot, so the re-run
 * was refused with a 429 for as long as the abandoned scan took to finish.
 * The handlers are `once`, so a second Ctrl-C while the cancel is in flight
 * gets the default action and ends the process at once.
 */
function cancelOnSignal(scanId, apiBase, headers) {
  let handling = false;
  for (const [signal, code] of [
    ["SIGINT", EXIT.SIGINT],
    ["SIGTERM", EXIT.SIGTERM],
  ]) {
    process.once(signal, async () => {
      if (handling) return;
      handling = true;
      console.error(hide(`Received ${signal}, cancelling scan ${scanId}.`));
      const outcome = await cancelScan(apiBase, scanId, headers);
      outcome.message = hide(outcome.message);
      console.error(outcome.message);
      if (jsonMode && !resultPrinted) {
        const failure = JSON.stringify({
          ok: false,
          error: `Interrupted by ${signal}. ${outcome.message}`,
          scanId,
          signal,
        });
        process.stdout.write(`${safeJson(failure)}\n`);
      }
      process.exit(code);
    });
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  target = opts.url ?? "";
  apiKey = opts.apiKey ?? "";
  jsonMode = opts.json === true;
  stdoutCarriesData = jsonMode || (Boolean(opts.report) && !opts.out);

  // Errors first. `vulnradar --typo` sets opts.error AND leaves command
  // undefined, and checking the help branch first printed bare usage with
  // nothing to say the flag had been rejected.
  // Every branch below routes through fail(), which is what makes --json mean
  // something on all of them. It applied to the scan paths only, so an
  // argument error wrote nothing at all to stdout and
  // `vulnradar scan $URL --json | jq -e .ok` got empty stdin - and jq exits 0
  // on empty input, so without `set -o pipefail` the shell reported the failed
  // pipeline as a pass. That is the exact bug fail() exists to close, left open
  // on the paths that never called it. (Do not gate on `.ok` for success: a
  // success document has no such key. The exit code is the signal.)
  if (opts.error) {
    console.error(USAGE);
    fail(`Error: ${redactArguments(opts.error)}`);
  }
  if (opts.help) {
    // Asking for help and getting it is success, and it belongs on stdout.
    console.log(USAGE);
    process.exit(EXIT.OK);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(EXIT.OK);
  }
  if (!opts.command) {
    console.error(USAGE);
    fail("Error: a command is required.");
  }
  if (opts.command !== "scan") {
    fail(
      `Unknown command: ${redactArguments(typedWord(opts.command))}. Did you mean "scan"?`,
    );
  }
  if (!opts.url) {
    console.error(USAGE);
    fail("Error: a URL to scan is required.");
  }
  if (!opts.apiKey) {
    fail(
      "Error: no API key. Pass --api-key or set VULNRADAR_TOKEN. Create one under Profile > Developer > API Keys.",
    );
  }
  // fetch repeats a header it cannot send in its error, the whole key with it.
  // Space around the key is dropped, and the key is sent without it.
  const sent = opts.apiKey.replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, "");
  if (/[\x00-\x1f\x7f]|[^\x00-\xff]/.test(sent)) {
    fail(
      "Error: the API key holds a character a key cannot have, such as a line break. Store the key as the secret's whole value, with nothing around it.",
    );
  }

  // At a terminal only, and never with --json: see notice.mjs.
  await updateNotice({ current: VERSION, json: opts.json });

  // Before the first request, so a path that cannot be written is found out
  // before a scan is started and charged. Only the folder is created, never
  // the file: nothing is written until there is a report to put in it.
  if (opts.out) {
    try {
      mkdirSync(dirname(opts.out), { recursive: true });
    } catch (err) {
      fail(
        `Could not create the folder for ${opts.out}: ${err?.message || err}`,
      );
    }
    try {
      refuseSymlink(opts.out);
    } catch (err) {
      fail(err.message);
    }
  }

  const headers = {
    Authorization: `Bearer ${sent}`,
    "Content-Type": "application/json",
    // Names the client in the API's logs and rate-limit records, so a CI
    // integration is distinguishable from a browser or a script.
    "User-Agent": `vulnradar-cli/${VERSION}`,
    "X-VulnRadar-Client": `cli/${VERSION}`,
  };
  const endpoint = `${opts.apiBase}/scan${opts.crawl ? "/crawl" : ""}`;

  let deadline = Date.now() + opts.timeout * 1000;

  /**
   * Fetch, bounded by the deadline the caller asked for.
   *
   * Neither request carried an AbortSignal, so `--timeout` only decided how
   * often the loop below re-read the clock: a connection that was accepted
   * and never answered was never interrupted, and the process sat there until
   * the CI runner's own timeout killed the whole job. Bounding each request by
   * the time left is what makes the flag mean what it says.
   */
  const fetchBounded = (target, init) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new DeadlineError();
    return apiFetch(target, {
      ...init,
      signal: AbortSignal.timeout(Math.min(remaining, REQUEST_TIMEOUT_MS)),
    });
  };

  // 1. Start the scan (returns its id; findings arrive via status polling).
  //
  // A 429 is one of three things (see classifyRateLimit). A busy slot is
  // waited out with a capped backoff, and that wait is added to the deadline
  // because it is not time spent on the scan the --timeout is about. A short
  // rate limit is retried after its Retry-After if it fits in what is left. A
  // spent daily quota is never retried: its wait is hours.
  let createRes;
  let createError = null;
  let createNote = "";
  let concurrentRetries = 0;
  let otherRetries = 0;
  let slotWaitedSeconds = 0;
  for (;;) {
    try {
      createRes = await fetchBounded(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(buildScanBody(opts)),
      });
    } catch (err) {
      fail(`Could not reach ${endpoint}: ${describeFetchError(err)}`);
    }
    noteDeprecation(createRes);
    if (createRes.ok) break;
    createError = await readErrorBody(createRes);
    if (createRes.status !== 429) break;

    const kind = classifyRateLimit(createRes.headers, createError.json);
    const plan = createRetryPlan({
      kind,
      retryAfter: retryAfterSeconds(createRes.headers.get("retry-after")),
      concurrentRetries,
      otherRetries,
      slotWaitedSeconds,
      secondsLeft: (deadline - Date.now()) / 1000,
    });
    if (!plan.retry) {
      createNote = plan.note;
      break;
    }
    if (plan.extendsBudget) {
      concurrentRetries += 1;
      slotWaitedSeconds += plan.wait;
      deadline += plan.wait * 1000;
      say(
        `Another scan is already running on this account; retrying in ${plan.wait}s.`,
      );
    } else {
      otherRetries += 1;
      say(`Rate limited; retrying in ${plan.wait}s.`);
    }
    await sleep(plan.wait * 1000);
  }
  const v4Hint = missingV4Hint(
    createRes.status,
    opts.apiBase,
    createRes.redirected ? createRes.url : "",
  );
  if (!createRes.ok) {
    fail(
      `Failed to start scan (HTTP ${createRes.status}): ${createError.snippet}${createNote}${v4Hint}${ofRequest(createError.requestId)}`,
      {
        status: createRes.status,
        ...(createError.code ? { statusCode: createError.code } : {}),
        ...(createError.requestId
          ? { requestId: createError.requestId }
          : {}),
      },
    );
  }
  const created = await readJson(createRes, endpoint, v4Hint);
  const scanId = scanIdOf(created);
  if (!scanId) fail("No scan id in the response.");
  if (!isScanIdSegment(scanId)) {
    fail("The API returned a scan id that cannot be used in a URL.");
  }
  activeScanId = scanId;
  // The handlers go in before the line is printed, because the line is the
  // promise that a signal from here on cancels the scan. Printed first, a
  // SIGINT or SIGTERM sent by whoever was watching for it took the default
  // action, and the abandoned scan held the account's concurrency slot.
  cancelOnSignal(scanId, opts.apiBase, headers);
  say(`Started scan ${scanId} for ${displayUrl(opts.url)}`);

  // 2. Poll until it completes.
  const statusUrl = `${opts.apiBase}/scan/status/${encodeURIComponent(scanId)}`;
  let result = null;
  let completed = false;
  let consecutiveFailures = 0;
  let lastProgress = "";
  // One status poll is made after the deadline passes, so a scan that
  // finished while the last sleep was running is not reported as a timeout.
  let polledPastDeadline = false;
  for (;;) {
    const remaining = deadline - Date.now();
    const pastDeadline = remaining < MIN_REQUEST_BUDGET_MS;
    if (pastDeadline) {
      if (polledPastDeadline) break;
      polledPastDeadline = true;
      // The final poll goes out on the deadline, not early, so a scan that
      // finishes in the last sliver is still seen as finished.
      if (remaining > 0) await sleep(remaining);
    }
    let body;
    try {
      const statusRes = pastDeadline
        ? await apiFetch(statusUrl, {
            headers,
            signal: AbortSignal.timeout(FINAL_POLL_TIMEOUT_MS),
          })
        : await fetchBounded(statusUrl, { headers });
      noteDeprecation(statusRes);
      const { bytes: raw, tooBig } = await readBody(
        statusRes,
        statusRes.ok ? BIG_BODY_BYTES : SMALL_BODY_BYTES,
      );
      if (tooBig && statusRes.ok) {
        fail(
          `The status of scan ${scanId} is a reply larger than 64 MB, which the CLI does not read.`,
          { status: statusRes.status },
        );
      }
      const text = textOf(raw);
      if (!statusRes.ok) {
        // 401 and 403 will not fix themselves: the key is wrong or the scan
        // is not this caller's. Anything else is worth another try.
        if (statusRes.status === 401 || statusRes.status === 403) {
          const json = jsonOrNull(text);
          const code = errorCode(json);
          const requestId = requestIdOf(statusRes.headers, json);
          const reason = snippetOf(text);
          fail(
            `Not authorized to read scan ${scanId} (HTTP ${statusRes.status})${reason ? `: ${reason}` : "."}${ofRequest(requestId)}`,
            {
              status: statusRes.status,
              ...(code ? { statusCode: code } : {}),
              ...(requestId ? { requestId } : {}),
            },
          );
        }
        // The API's own "Scan not found" means the scan is gone (deleted
        // while polling), not that the network blinked. A bare or HTML 404 is
        // as likely to be a gateway, so that one is still retried.
        if (statusRes.status === 404) {
          const parsed = jsonOrNull(text);
          if (
            errorCode(parsed) === "SCAN_NOT_FOUND" ||
            parsed?.error === "Scan not found"
          ) {
            fail(`Scan ${scanId} not found (deleted while polling?).`, {
              status: 404,
            });
          }
        }
        throw new TransientError(`HTTP ${statusRes.status}`);
      }
      body = parsePollBody(text, statusRes.status);
    } catch (err) {
      if (pastDeadline) break;
      // A poll is capped by the time left, so against a server slower than
      // that it is aborted on the deadline. That is the budget ending on
      // schedule, not the network failing, so it prints nothing and counts
      // for nothing: the next pass makes the final poll. A timeout with time
      // still left was the per-request cap, and is a real failure below.
      if (
        err?.name === "TimeoutError" &&
        deadline - Date.now() < MIN_REQUEST_BUDGET_MS
      ) {
        continue;
      }
      // A default scan polls roughly sixty times and a crawl closer to two
      // hundred, so one blip from a proxy or a load balancer used to fail a
      // build for a scan that was succeeding: the run went red while the
      // result landed in the user's history. Transient means transient.
      consecutiveFailures += 1;
      if (consecutiveFailures > MAX_CONSECUTIVE_POLL_FAILURES) {
        fail(
          `Lost contact with the API while polling scan ${scanId}: ${describeFetchError(err)}`,
        );
      }
      say(
        `Status poll failed (${describeFetchError(err)}); retrying (${consecutiveFailures}/${MAX_CONSECUTIVE_POLL_FAILURES}).`,
      );
      await sleep(
        Math.max(0, Math.min(opts.pollInterval * 1000, deadline - Date.now())),
      );
      continue;
    }
    consecutiveFailures = 0;
    if (body.status === "completed") {
      result = body.result ?? null;
      completed = true;
      break;
    }
    if (body.status === "failed") {
      // Why it failed, when the API says (a bad certificate on the target and
      // a server restart are both "failed", and a pipeline reacts to them
      // differently). Appended last so the "Scan failed: " prefix people grep
      // for is unchanged, and an old server that sends no kind prints none.
      const kind =
        typeof body.failureKind === "string" && body.failureKind
          ? body.failureKind
          : null;
      fail(
        `Scan failed: ${logSafe(hide(failureOf(body) || "unknown error"))}${kind ? ` [${logSafe(kind)}]` : ""}`,
        kind ? { failureKind: kind } : {},
      );
    }
    if (pastDeadline) break;
    // Said when it moves, not on every poll: a slow category must not repeat
    // itself, but a crawl that is silent for fifteen minutes looks hung.
    const progress = describeProgress(body);
    if (progress && progress !== lastProgress) {
      lastProgress = progress;
      say(progress);
    }
    // Never past the deadline: the sleep that ends exactly on it is followed
    // by the final poll, not by a wait for the next interval.
    await sleep(
      Math.max(0, Math.min(opts.pollInterval * 1000, deadline - Date.now())),
    );
  }
  if (!completed) {
    let outcome;
    if (opts.cancelOnTimeout) {
      outcome = await cancelScan(opts.apiBase, scanId, headers);
    }
    fail(
      `Timed out after ${opts.timeout}s waiting for scan ${scanId}. ${
        outcome
          ? outcome.message
          : "It is still running on the server; pass --cancel-on-timeout to cancel it when the timeout runs out."
      }`,
    );
  }
  // Fail closed. A missing summary read as zeros would pass a response the
  // CLI did not understand, and a gate that cannot judge must not pass.
  if (!hasSummary(result)) {
    fail(
      `Scan ${scanId} completed but its result has no summary object, so the thresholds cannot be judged.`,
    );
  }

  // 3. Report what was found and what was not looked at.
  const counts = gateCounts(result, {
    includeSuppressed: opts.includeSuppressed,
  });
  // The same refusal, worded the same, as the Action and the GitLab template:
  // a count the gate cannot compare must not pass. The value is not echoed.
  if (counts.unreadable !== null) {
    fail(
      `Scan ${scanId} reported a ${counts.unreadable} count that is not a whole number, so the thresholds cannot be judged.`,
    );
  }
  const incomplete = incompleteOutcome(result, opts);
  if (opts.json) {
    const printed = JSON.stringify(redactEchoes(result, opts.url), null, 2);
    // The configured key only: a finding may show a key found on the site.
    await writeStdout(`${safeJson(redactKeys(printed, apiKey, false))}\n`);
    resultPrinted = true;
  }
  say(
    `Scan complete: critical=${counts.critical} high=${counts.high} medium=${counts.medium} low=${counts.low} total=${counts.total}`,
  );
  if (counts.suppressed > 0) {
    say(
      `${counts.suppressed} suppressed by false-positive verdicts, not counted (--include-suppressed counts them).`,
    );
  }
  // Always, to stderr, and whether or not the run fails on it: a passing gate
  // that never saw the page, or skipped DNS, has to say so.
  for (const line of describeNotChecked(incomplete, hide))
    console.error(hide(line));

  // 4. Download the report, if one was asked for.
  //
  // Before the gate, deliberately. A pipeline that fails the build on a new
  // critical is exactly the pipeline that wants the SARIF it was going to
  // upload, and exiting first would leave the upload step with no file.
  //
  // A failure here is recorded and reported, never fatal on its own: the gate
  // is judged below and a failed gate still exits 1. It used to exit 2 from
  // here, which a pipeline that tolerates 2 as "VulnRadar hiccuped" (the
  // GitLab template suggests exactly that) would merge past a build with
  // criticals, and in --json mode it wrote a second document after the result.
  //
  // It also gets its own request timeout rather than what is left of
  // --timeout, which says how long to wait for the SCAN: a scan that finishes
  // one second inside the budget would otherwise have no time left to fetch
  // anything, and the run would report a failure for work that succeeded.
  let reportFailed = false;
  if (opts.report) {
    const reportError = (message) => {
      reportFailed = true;
      console.error(hide(message));
    };
    const target = reportRequestUrl(opts.apiBase, scanId, opts);
    let bytes = null;
    // One 502 from a proxy must not fail a build whose scan passed.
    let retries = 0;
    const retry = async (why) => {
      if (retries >= MAX_REPORT_RETRIES) return false;
      retries += 1;
      say(
        `Report download failed (${why}); retrying (${retries}/${MAX_REPORT_RETRIES}).`,
      );
      await sleep(Math.min(opts.pollInterval * 1000, REQUEST_TIMEOUT_MS));
      return true;
    };
    for (;;) {
      try {
        const res = await apiFetch(target, {
          headers,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
        noteDeprecation(res);
        if (!res.ok) {
          const { snippet, requestId } = await readErrorBody(res);
          if (res.status >= 500 && (await retry(`HTTP ${res.status}`))) continue;
          reportError(
            `Could not download the ${opts.report} report (HTTP ${res.status}): ${snippet}${ofRequest(requestId)}`,
          );
        } else {
          const download = await readBody(res, BIG_BODY_BYTES);
          if (download.tooBig) {
            reportError(
              `The ${opts.report} report is larger than 64 MB, which the CLI does not download.`,
            );
          } else {
            bytes = download.bytes;
          }
        }
      } catch (err) {
        // A timeout already cost half a minute, so it is not repeated.
        const why = describeFetchError(err);
        if (err?.name !== "TimeoutError" && (await retry(why))) continue;
        reportError(`Could not download the ${opts.report} report: ${why}`);
      }
      break;
    }
    if (bytes) {
      if (opts.out) {
        try {
          writeFileNoFollow(opts.out, bytes);
          say(`Wrote the ${opts.report} report to ${opts.out}.`);
        } catch (err) {
          reportError(`Could not write ${opts.out}: ${err?.message || err}`);
        }
      } else {
        let text = bytes.toString("utf8");
        // A file gets the server's bytes. A terminal or a log gets a report
        // with nothing in it to act on.
        if (!stdoutIsFile()) {
          // safeJson assumes a JSON document, so a body that is not one gets
          // the text treatment instead.
          const isJson =
            ["json", "sarif"].includes(opts.report) && jsonOrNull(text) !== null;
          text = isJson ? safeJson(text) : defuseReport(text);
        }
        await writeStdout(text.endsWith("\n") ? text : `${text}\n`);
      }
    }
  }

  // 5. Judge. A failed gate wins over everything: it is a real result.
  const { failed, reasons } = evaluateGate(counts, {
    maxCritical: opts.maxCritical,
    maxHigh: opts.maxHigh,
    maxMedium: opts.maxMedium,
  });
  if (failed) {
    for (const r of reasons) console.error(r);
    // EXIT.GATE_FAILED, not EXIT.ERROR. The scan ran and the answer was "too
    // many findings" - this is the one non-zero exit that means the tool
    // worked, and the whole reason a pipeline can act on it.
    process.exit(EXIT.GATE_FAILED);
  }
  if (incomplete.blocking) {
    console.error(
      `Exiting ${EXIT.INCOMPLETE}: the scan did not check ${incomplete.blockingAreas
        .map((a) => a.label)
        .join(
          "; ",
        )}. A pass here would mean nothing was looked at. Pass --allow-incomplete to accept a partial scan.`,
    );
    process.exit(EXIT.INCOMPLETE);
  }
  process.exit(reportFailed ? EXIT.ERROR : EXIT.OK);
}

main().catch((err) => {
  fail(`Unexpected error: ${err?.message || err}`);
});
