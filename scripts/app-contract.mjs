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
  route: `${RAW}app/api/v3/history/%5Bid%5D/report/route.ts`,
};

/** The block between `start` and the next line that is only a closing mark. */
function block(source, start, end, what) {
  const from = source.search(start);
  const length = from === -1 ? -1 : source.slice(from).search(end);
  if (length === -1) throw new Error(`could not find the ${what}`);
  return source.slice(from, from + length);
}

/**
 * Every area the website can report: the keys written out in its label map,
 * and the slugs the map takes from named constants.
 */
export function appSlugs(labels, constants) {
  const map = block(labels, /const INCOMPLETE_LABELS\b/, /^};/m, "labels");
  const written = [...map.matchAll(/^ {2}"?([a-z][a-z0-9-]*)"?:/gm)];
  const named = constants.flatMap((source) => [
    ...source.matchAll(/\b[A-Z_]*INCOMPLETE[A-Z_]*\s*=\s*"([a-z0-9-]+)"/g),
  ]);
  if (written.length === 0) throw new Error("could not read the labels");
  if (named.length === 0) throw new Error("could not read the constants");
  return [...new Set([...written, ...named].map((m) => m[1]))].sort();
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

async function read(url) {
  const reply = await fetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!reply.ok) throw new Error(`${url} answered HTTP ${reply.status}`);
  return reply.text();
}

async function main() {
  const [labels, route, ...constants] = await Promise.all(
    [SOURCES.labels, SOURCES.route, ...SOURCES.constants].map(read),
  );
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
