// Checks on what ships and how it ships. The suite in vulnradar.test.mjs runs
// against the source tree, where every file is present, so a module missing
// from `files`, a lifecycle script or a drifted workflow would pass it.
//
// ci.yml also installs the packed tarball and runs it; this is the part of
// that proof which needs no runner.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { USAGE } from "./lib.mjs";

const ROOT = import.meta.dirname;
const read = (file) => readFileSync(path.join(ROOT, file), "utf8");

const pkg = JSON.parse(read("package.json"));
const REPOSITORY = "https://github.com/VulnRadar/vulnradar-cli";

/** Relative specifiers a module imports or re-exports, lazy ones included. */
function relativeImports(source) {
  const from =
    /(?:^|\n)\s*(?:import|export)\b[^;]*?\bfrom\s*["'](\.{1,2}\/[^"']+)["']/g;
  const bare = /(?:^|\n)\s*import\s*["'](\.{1,2}\/[^"']+)["']/g;
  const lazy = /\bimport\(\s*["'](\.{1,2}\/[^"']+)["']/g;
  return [from, bare, lazy].flatMap((re) =>
    [...source.matchAll(re)].map((m) => m[1]),
  );
}

/** A workflow without its comment lines, so prose satisfies no check. */
function workflow(name) {
  return read(`.github/workflows/${name}`)
    .split("\n")
    .filter((line) => !line.trim().startsWith("#"))
    .join("\n");
}

/** One job of a workflow: its header and everything indented under it. */
function job(source, id) {
  const lines = source.split("\n");
  const start = lines.indexOf(`  ${id}:`);
  assert.notEqual(start, -1, `no ${id} job`);
  const length = lines.slice(start + 1).findIndex((l) => /^ {0,2}\S/.test(l));
  return lines
    .slice(start, length === -1 ? undefined : start + 1 + length)
    .join("\n");
}

test("package: files lists only files that exist", () => {
  for (const file of pkg.files) {
    assert.ok(existsSync(path.join(ROOT, file)), file);
  }
});

test("package: every module a published file imports is published", () => {
  // package.json is always in the tarball, whatever `files` says.
  const published = new Set([...pkg.files, "package.json"]);
  const entry = relativeImports(read(pkg.bin.vulnradar));
  // A reader that matched nothing would pass the loop below for any file.
  assert.ok(entry.includes("./lib.mjs"));
  for (const file of pkg.files.filter((f) => f.endsWith(".mjs"))) {
    for (const spec of relativeImports(read(file))) {
      const target = path.posix.join(path.posix.dirname(file), spec);
      assert.ok(published.has(target), `${file} imports ${spec}`);
    }
  }
});

test("package: every module of the program is in files", () => {
  // The tarball holds exactly `files` (ci.yml compares them), so a module left
  // off the list would install a CLI that cannot start.
  for (const file of ["lib.mjs", "notice.mjs", "write.mjs", "loopback.mjs"]) {
    assert.ok(pkg.files.includes(file), file);
  }
});

test("package: the one bin is vulnradar and it is published", () => {
  assert.equal(pkg.name, "vulnradar");
  assert.deepEqual(Object.keys(pkg.bin), ["vulnradar"]);
  assert.ok(pkg.files.includes(pkg.bin.vulnradar));
});

test("package: no dependencies", () => {
  for (const field of [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "bundleDependencies",
  ]) {
    assert.equal(pkg[field], undefined, field);
  }
});

test("package: no script that npm runs on pack, publish or install", () => {
  for (const hook of [
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "prepublishOnly",
    "prepare",
    "prepack",
    "postpack",
    "publish",
    "postpublish",
  ]) {
    assert.equal(pkg.scripts?.[hook], undefined, hook);
  }
});

test("package: names this repository, which provenance checks", () => {
  assert.deepEqual(pkg.repository, {
    type: "git",
    url: `git+${REPOSITORY}.git`,
  });
  assert.equal(pkg.bugs?.url, `${REPOSITORY}/issues`);
});

test("README: points at this repository and documents every flag", () => {
  const readme = read("README.md");
  assert.ok(readme.includes(`git clone ${REPOSITORY}.git`));
  assert.doesNotMatch(readme, /cd vulnradar\.dev\/cli/);
  const flags = new Set(USAGE.match(/--[a-z][a-z-]*/g));
  assert.ok(flags.size > 10);
  for (const flag of flags) assert.ok(readme.includes(flag), flag);
});

test("package: keeps the project credits", () => {
  assert.equal(pkg.author, "RejectModders");
  const readme = read("README.md");
  assert.match(readme, /made by RejectModders/i);
  assert.ok(
    readme.includes(
      "VulnRadar, operated by WSLATL LLC (a Missouri limited liability company, doing business as VulnRadar).",
    ),
    "who operates VulnRadar",
  );
});

test("ci.yml: a user's install has no advisory and no deprecation", () => {
  const matrix = job(workflow("ci.yml"), "cli-matrix");
  assert.doesNotMatch(matrix, /--no-audit/);
  assert.match(matrix, /^ {10}npm audit$/m);
  assert.ok(matrix.includes("grep -qi 'deprecat' install.log"));
});

test("help and README: authorized use and the legal pages", () => {
  for (const text of [USAGE, read("README.md")]) {
    assert.match(text, /only sites you own or are authorized to test/i);
    for (const page of ["terms", "privacy", "acceptable-use"]) {
      assert.ok(text.includes(`https://vulnradar.dev/legal/${page}`), page);
    }
  }
});

test("help and README: the scanning responsibility is stated and linked", () => {
  const page = "https://vulnradar.dev/legal/acceptable-use#scanning-responsibility";
  for (const text of [USAGE, read("README.md")]) {
    assert.match(text, /responsible for\s+what you scan/i);
    assert.ok(text.includes(page), "the acceptable use anchor");
  }
  const readme = read("README.md");
  for (const anchor of ["authorized-use-only", "indemnification"]) {
    assert.ok(
      readme.includes(`https://vulnradar.dev/legal/terms#${anchor}`),
      anchor,
    );
  }
});

test("README: says what is sent, and that nothing else is", () => {
  const readme = read("README.md");
  assert.match(readme, /no telemetry and no analytics/);
  assert.match(readme, /The only other request is the check for a \[new version\]/);
  assert.match(readme, /GNU General Public License/);
});

test("SECURITY.md: exists and the README links it", () => {
  assert.match(read("SECURITY.md"), /security@vulnradar\.dev/);
  assert.ok(read("README.md").includes(`${REPOSITORY}/blob/main/SECURITY.md`));
});

test("CHANGELOG.md: mentions the version in package.json", () => {
  assert.ok(read("CHANGELOG.md").includes(pkg.version));
});

test("ci.yml: tests the engines floor on Linux, Windows and macOS", () => {
  const floor = /^>=(\d+\.\d+\.\d+)$/.exec(pkg.engines.node)?.[1];
  assert.ok(floor, "engines.node is >=<exact patch>");
  const matrix = job(workflow("ci.yml"), "cli-matrix");
  assert.ok(matrix.includes("os: [ubuntu-latest, windows-latest]"));
  assert.ok(matrix.includes(`- node: floor\n            version: "${floor}"`));
  // Without this every leg would run the Node in .nvmrc.
  assert.ok(matrix.includes("node-version: ${{ matrix.version }}"));
  assert.ok(matrix.includes("run: npm test"));
  // macOS runs the matrix's own steps after setting up each Node in turn.
  const macos = job(workflow("ci.yml"), "cli-macos");
  assert.match(macos, /^ {4}runs-on: macos-latest$/m);
  const legs = macos.split("- name: Setup Node.js").slice(1);
  assert.equal(legs.length, 3);
  for (const [i, version] of [
    "node-version-file: .nvmrc",
    `node-version: "${floor}"`,
    'node-version: "lts/*"',
  ].entries()) {
    assert.ok(legs[i].includes(version), version);
    assert.match(legs[i], /^ {6}- \*run-tests\n {6}- \*install-and-run$/m);
  }
  assert.match(matrix, /- &run-tests\n {8}name: .+\n {8}run: npm test$/m);
  assert.match(matrix, /- &install-and-run$/m);
});

test("package-lock.json: exists and describes exactly this package", () => {
  // Without a lockfile every install resolves afresh, and `npm audit` cannot
  // check what users get. A release PR that raises the version must raise it
  // here too (`npm version` does both).
  const lock = JSON.parse(read("package-lock.json"));
  assert.ok(lock.lockfileVersion >= 3);
  assert.equal(lock.name, pkg.name);
  assert.equal(lock.version, pkg.version);
  const root = lock.packages[""];
  assert.equal(root.version, pkg.version);
  assert.deepEqual(root.engines, pkg.engines);
  assert.deepEqual(root.bin, pkg.bin);
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    assert.equal(root[field], undefined, field);
  }
  // No dependency, so nothing but the root.
  assert.deepEqual(Object.keys(lock.packages), [""]);
});

test("ci.yml: audits for high and critical advisories on every run, daily", () => {
  const ci = workflow("ci.yml");
  const audit = job(ci, "audit");
  assert.ok(audit.includes("npm audit --audit-level=high"));
  // No `if`: pull requests, pushes, manual runs and the schedule all audit.
  assert.doesNotMatch(audit, /^ {4}if:/m);
  assert.match(ci, /^ {4}- cron: "[0-9]+ [0-9]+ \* \* \*"$/m);
});

test("release.yml: refuses to publish while a high or critical advisory is open", () => {
  const release = workflow("release.yml");
  assert.ok(job(release, "gate").includes("npm audit --audit-level=high"));
  // The publish job only runs once the gate has passed.
  assert.match(job(release, "publish"), /^ {4}needs: gate$/m);
});

test("ci.yml: the CLI check fails when any leg does", () => {
  // A skipped required check counts as passing, so the job must always run.
  const cli = job(workflow("ci.yml"), "cli");
  assert.match(cli, /^ {4}name: CLI$/m);
  assert.match(cli, /^ {4}needs: \[cli-matrix, cli-macos\]$/m);
  assert.match(cli, /^ {4}if: always\(\)$/m);
  assert.ok(cli.includes("join(needs.*.result, ' ')"));
});

test(".nvmrc: an exact Node that trusted publishing accepts", () => {
  const pin = /^22\.(\d+)\.\d+$/.exec(read(".nvmrc").trim());
  assert.ok(pin, "an exact 22.x patch");
  // npm requires Node 22.14.0 or newer to publish over OIDC.
  assert.ok(Number(pin[1]) >= 14);
});

test("release.yml: publishes once, with provenance and no stored token", () => {
  const release = workflow("release.yml");
  assert.deepEqual(release.match(/\bnpm publish\b.*$/gm), [
    "npm publish --ignore-scripts --provenance --access public",
  ]);
  assert.doesNotMatch(release, /NPM_TOKEN|NODE_AUTH_TOKEN|secrets\./);
  assert.doesNotMatch(release, /write-all/);
  assert.match(release, /^permissions: \{\}$/m);
  // The OIDC token exists in the publish job and nowhere else.
  assert.equal(release.match(/id-token:\s*write/g)?.length, 1);
  assert.match(job(release, "publish"), /id-token:\s*write/);
});

test("release.yml: publishes only what the gate checked", () => {
  const release = workflow("release.yml");
  assert.match(
    job(release, "gate"),
    /^ {4}if: \$\{\{ !github\.event\.release\.prerelease \}\}$/m,
  );
  const publish = job(release, "publish");
  assert.match(publish, /^ {4}needs: gate$/m);
  assert.ok(publish.includes("ref: ${{ needs.gate.outputs.sha }}"));
  // The environment npmjs.com trusts, together with this file's name.
  assert.match(publish, /^ {4}environment: npm$/m);
  assert.ok(publish.includes("node-version-file: .nvmrc"));
  const npm = /npm install --global --ignore-scripts "npm@(\d+)\.(\d+)\.(\d+)"/
    .exec(publish)
    ?.slice(1)
    .map(Number);
  assert.ok(npm, "one exact npm, installed without scripts");
  // The first npm that can publish over OIDC is 11.5.1.
  assert.ok(npm[0] > 11 || (npm[0] === 11 && (npm[1] > 5 || (npm[1] === 5 && npm[2] >= 1))));
});
