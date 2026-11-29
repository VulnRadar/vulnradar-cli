// The reader of the website's lists, tried on text shaped like its files. It
// reaches no network: .github/workflows/app-contract.yml does that.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  appFormats,
  appSlugs,
  differences,
  SOURCES,
} from "./scripts/app-contract.mjs";
import { INCOMPLETE_LABELS, REPORT_FORMATS } from "./lib.mjs";

const LABELS = `
import { CRAWL_INCOMPLETE_LABELS } from "./crawl-incomplete";
export const INCOMPLETE_LABELS: Record<string, string> = {
  dns: "DNS records",
  "live-fetch": "Live page fetch",
  ...CRAWL_INCOMPLETE_LABELS,
  "bot-challenge":
    "The page, its headers and its files: refused",
  [PAGE_UNREACHABLE_INCOMPLETE]: PAGE_UNREACHABLE_LABEL,
};
export function describe(areas) {
  return { other: 1 };
}
`;
const CONSTANTS = `
export const CRAWL_TIME_LIMIT_INCOMPLETE = "crawl-time-limit";
export const CRAWL_INCOMPLETE_LABELS: Record<string, string> = {
  // a comment inside the map
  [CRAWL_TIME_LIMIT_INCOMPLETE]:
    "Some crawled pages",
  "crawl-written": "A key written out in a spread map",
};
export const PAGE_UNREACHABLE_INCOMPLETE = "page-unreachable";
export const PAGE_UNREACHABLE_LABEL = "The page itself";
`;
const ROUTE = `
const FORMATS = [
  "json",
  "sarif",
] as const;
const OTHER = ["no"];
`;

test("appSlugs: written keys and the named constants", () => {
  assert.deepEqual(appSlugs(LABELS, [CONSTANTS]), [
    "bot-challenge",
    "crawl-time-limit",
    "crawl-written",
    "dns",
    "live-fetch",
    "page-unreachable",
  ]);
});

test("appFormats: the route's list", () => {
  assert.deepEqual(appFormats(ROUTE), ["json", "sarif"]);
});

test("a file that changed shape is an error, not an empty list", () => {
  const empty = "export const x = 1;";
  assert.throws(() => appSlugs(empty, [CONSTANTS]), /INCOMPLETE_LABELS/);
  assert.throws(() => appSlugs(LABELS, ["const y = 2;"]), /CRAWL_INCOMP/);
  // A new area defined somewhere the check does not read must not pass.
  for (const [line, name] of [
    ["  ...WAF_LABELS,", /WAF_LABELS/],
    ["  [WAF_INCOMPLETE]: WAF_LABEL,", /WAF_INCOMPLETE/],
    ["  wafBlocked,", /wafBlocked/],
  ]) {
    const labels = LABELS.replace('  dns: "DNS records",', line);
    assert.throws(() => appSlugs(labels, [CONSTANTS]), name, line);
  }
  assert.throws(() => appFormats("const OTHER = [];"), /FORMATS/);
});

test("differences: each side's extras are named", () => {
  assert.deepEqual(differences("area", ["a", "b"], ["a", "b"]), []);
  assert.deepEqual(differences("area", ["a", "new"], ["a", "old"]), [
    "The website has the area new, and the CLI does not.",
    "The CLI has the area old, and the website does not.",
  ]);
});

test("the sources are public files of the website repository", () => {
  for (const url of Object.values(SOURCES).flat()) {
    assert.ok(
      url.startsWith(
        "https://raw.githubusercontent.com/VulnRadar/vulnradar.dev/main/",
      ),
      url,
    );
  }
  assert.ok(Object.keys(INCOMPLETE_LABELS).length > 5);
  assert.ok(Object.keys(REPORT_FORMATS).length > 3);
});
