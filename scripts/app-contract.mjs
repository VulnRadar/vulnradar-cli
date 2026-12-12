// Compares the two lists the CLI copies from the website with the website's
// own: the areas a scan can report as not checked, and the report formats.
//
//   node scripts/app-contract.mjs
//
// It reads the public source of VulnRadar/vulnradar.dev's main branch, so it
// runs on a schedule and not on pull requests. A file that moved or changed
// shape fails it too: an empty list would otherwise look like agreement.

import { pathToFileURL } from "node:url";
import { INCOMPLETE_LABELS, REPORT_FORMATS } from "../lib.mjs";

const RAW =
  "https://raw.githubusercontent.com/VulnRadar/vulnradar.dev/main/";

export const SOURCES = {
  labels: `${RAW}lib/scanner/incomplete-labels.ts`,
  constants: [
    `${RAW}lib/scanner/crawl-incomplete.ts`,
    `${RAW}lib/scanner/target-failure.ts`,
  ],
  // The new path first: the website keeps the v3 routes for a while after it
  // adds the v4 ones, so a file that has not moved yet is still found.
  route: [
    `${RAW}app/api/v4/history/%5Bid%5D/report/route.ts`,
    `${RAW}app/api/v3/history/%5Bid%5D/report/route.ts`,
  ],
};

/** The block between `start` and the next line that is only a closing mark. */
function block(source, start, end, what) {
  const from = source.search(start);
  const length = from === -1 ? -1 : source.slice(from).search(end);
  if (length === -1) throw new Error(`could not find the ${what}`);
  return source.slice(from, from + length);
}

/**
 * Every area the website can report: the keys of its label map, including the
 * ones it takes from named constants and from other maps. A line of the map
 * that cannot be followed to a slug is an error, because it may be a new area.
 */
export function appSlugs(labels, constants) {
  const sources = [labels, ...constants];
  const slugs = new Set();
  const follow = (name) => {
    const start = new RegExp(`const ${name}\\b[^=]*= \\{\n`);
    const source = sources.find((text) => start.test(text));
    if (!source) throw new Error(`could not find the map ${name}`);
    const map = block(source, start, /^};/m, `map ${name}`);
    for (const line of map.split("\n").slice(1)) {
      // Entries sit two spaces in; deeper lines continue a value.
      if (!/^ {2}[^ /*]/.test(line)) continue;
      const spread = /^ {2}\.\.\.(\w+),/.exec(line);
      const written = /^ {2}"?([a-z][a-z0-9-]*)"?:/.exec(line);
      const computed = /^ {2}\[(\w+)\]:/.exec(line);
      if (spread) follow(spread[1]);
      else if (written) slugs.add(written[1]);
      else if (computed) slugs.add(constant(computed[1]));
      else throw new Error(`could not read the map line "${line.trim()}"`);
    }
  };
  const constant = (name) => {
    const value = new RegExp(`const ${name}\\s*=\\s*"([a-z0-9-]+)"`);
    const found = sources.map((text) => value.exec(text)).find(Boolean);
    if (!found) throw new Error(`could not find the constant ${name}`);
    return found[1];
  };
  follow("INCOMPLETE_LABELS");
  if (slugs.size === 0) throw new Error("could not read the labels");
  return [...slugs].sort();
}

export function appFormats(route) {
  const list = block(route, /const FORMATS = \[/, /\]/, "FORMATS list");
  return [...list.matchAll(/"([a-z]+)"/g)].map((m) => m[1]).sort();
}

export function differences(what, app, cli) {
  return [
    ...app
      .filter((item) => !cli.includes(item))
      .map(
        (item) => `The website has the ${what} ${item}, and the CLI does not.`,
      ),
    ...cli
      .filter((item) => !app.includes(item))
      .map(
        (item) => `The CLI has the ${what} ${item}, and the website does not.`,
      ),
  ];
}

async function read(url, request = fetch) {
  const reply = await request(url, { signal: AbortSignal.timeout(30_000) });
  if (!reply.ok) {
    throw Object.assign(new Error(`${url} answered HTTP ${reply.status}`), {
      status: reply.status,
    });
  }
  return reply.text();
}

/** The first of `urls` that exists. Only a 404 moves on; any other failure stops. */
export async function readFirst(urls, request = fetch) {
  const missing = [];
  for (const url of urls) {
    try {
      return await read(url, request);
    } catch (err) {
      if (err.status !== 404) throw err;
      missing.push(err.message);
    }
  }
  throw new Error(missing.join("; "));
}

async function main() {
  const [labels, route, ...constants] = await Promise.all([
    read(SOURCES.labels),
    readFirst(SOURCES.route),
    ...SOURCES.constants.map((url) => read(url)),
  ]);
  const found = [
    ...differences(
      "area",
      appSlugs(labels, constants),
      Object.keys(INCOMPLETE_LABELS),
    ),
    ...differences(
      "report format",
      appFormats(route),
      Object.keys(REPORT_FORMATS),
    ),
  ];
  for (const line of found) console.log(`::error::${line}`);
  if (found.length === 0) console.log("The CLI's lists match the website's.");
  return found.length === 0 ? 0 : 1;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = await main();
}
