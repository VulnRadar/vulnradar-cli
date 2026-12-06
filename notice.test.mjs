// The notice that a newer version is on npm. Nothing here reaches the network:
// the registry is a function the tests pass in, and the cache is a temporary
// file.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { cacheFile, newerVersion, updateNotice } from "./notice.mjs";

const HOUR = 3_600_000;
const NOW = 1_800_000_000_000;

/** One call in a terminal, with a registry that answers `latest`. */
async function run({ cache, latest = "0.4.0", reply, ...options } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-notice-"));
  const file = path.join(dir, "nested", "update.json");
  const asked = [];
  const lines = [];
  try {
    if (cache !== undefined) {
      writeFileSync(
        path.join(dir, "seed.json"),
        typeof cache === "string" ? cache : JSON.stringify(cache),
      );
    }
    await updateNotice({
      current: "0.3.0",
      env: {},
      isTTY: true,
      now: NOW,
      file: cache === undefined ? file : path.join(dir, "seed.json"),
      write: (line) => lines.push(line),
      fetch: async (url, init) => {
        asked.push({ url, init });
        if (reply) return reply();
        return Response.json({ version: latest });
      },
      ...options,
    });
    let saved = null;
    try {
      saved = JSON.parse(
        readFileSync(
          cache === undefined ? file : path.join(dir, "seed.json"),
          "utf8",
        ),
      );
    } catch {
      saved = null;
    }
    return { asked, lines, saved };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("notice: a newer version is named once, and remembered", async () => {
  const { asked, lines, saved } = await run();
  assert.equal(lines.length, 1);
  assert.match(lines[0], /0\.4\.0/);
  assert.match(lines[0], /0\.3\.0/);
  assert.match(lines[0], /npx vulnradar@latest/);
  assert.deepEqual(saved, { checkedAt: NOW, latest: "0.4.0" });
  assert.equal(asked.length, 1);
  assert.equal(asked[0].url, "https://registry.npmjs.org/vulnradar/latest");
});

test("notice: the request says nothing about the caller", async () => {
  const { asked } = await run();
  assert.deepEqual(Object.keys(asked[0].init.headers), ["accept"]);
  assert.ok(asked[0].init.signal instanceof AbortSignal);
});

test("notice: silent when this version is the latest or newer", async () => {
  for (const latest of ["0.3.0", "0.2.9"]) {
    assert.deepEqual((await run({ latest })).lines, []);
  }
});

test("notice: a recent check is reused without asking again", async () => {
  const { asked, lines } = await run({
    cache: { checkedAt: NOW - HOUR, latest: "0.5.0" },
  });
  assert.equal(asked.length, 0);
  assert.match(lines[0], /0\.5\.0/);
});

test("notice: an old or damaged cache is checked again", async () => {
  for (const cache of [
    { checkedAt: NOW - 25 * HOUR, latest: "0.3.0" },
    { checkedAt: NOW + 25 * HOUR, latest: "0.3.0" },
    "not json",
    "null",
  ]) {
    const { asked, lines } = await run({ cache });
    assert.equal(asked.length, 1, JSON.stringify(cache));
    assert.equal(lines.length, 1);
  }
});

for (const [name, options] of [
  ["output that is not a terminal", { isTTY: false }],
  ["--json", { json: true }],
  ["CI", { env: { CI: "true" } }],
  ["GitHub Actions without CI", { env: { GITHUB_ACTIONS: "true" } }],
  ["GitLab CI without CI", { env: { GITLAB_CI: "true" } }],
  ["Buildkite", { env: { BUILDKITE: "true" } }],
  ["TeamCity", { env: { TEAMCITY_VERSION: "2026.1" } }],
  ["CodeBuild", { env: { CODEBUILD_BUILD_ID: "b:1" } }],
  ["Azure Pipelines", { env: { TF_BUILD: "True" } }],
  ["Jenkins", { env: { JENKINS_URL: "https://ci.example" } }],
  ["VULNRADAR_NO_UPDATE_CHECK", { env: { VULNRADAR_NO_UPDATE_CHECK: "1" } }],
  ["NO_UPDATE_NOTIFIER", { env: { NO_UPDATE_NOTIFIER: "1" } }],
]) {
  test(`notice: nothing is asked or printed with ${name}`, async () => {
    const { asked, lines, saved } = await run(options);
    assert.equal(asked.length, 0);
    assert.deepEqual(lines, []);
    assert.equal(saved, null);
  });
}

test("notice: a registry that fails is silent and not asked again at once", async () => {
  for (const reply of [
    () => {
      throw new Error("offline");
    },
    () => new Response("nope", { status: 503 }),
    () => new Response("<html>", { status: 200 }),
  ]) {
    const { lines, saved } = await run({ reply });
    assert.deepEqual(lines, []);
    assert.equal(saved.checkedAt, NOW);
  }
});

test("notice: only a plain version number from the registry is printed", async () => {
  for (const latest of ["9.9.9\n::error::x", "9.9.9-rc.1", "latest", 12, null]) {
    const { lines } = await run({ latest });
    assert.deepEqual(lines, [], String(latest));
  }
  // The same rule for what a cache file holds.
  const { lines } = await run({
    cache: { checkedAt: NOW - HOUR, latest: "9.9.9\u001b[2J" },
  });
  assert.deepEqual(lines, []);
});

test("notice: a cache that cannot be written does not fail the run", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-notice-"));
  const blocker = path.join(dir, "blocker");
  writeFileSync(blocker, "a file, so no folder can be made under it");
  const lines = [];
  try {
    await updateNotice({
      current: "0.3.0",
      env: {},
      isTTY: true,
      now: NOW,
      file: path.join(blocker, "update.json"),
      write: (line) => lines.push(line),
      fetch: async () => Response.json({ version: "0.4.0" }),
    });
    assert.equal(lines.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("newerVersion: compares numbers, not text", () => {
  assert.equal(newerVersion("0.9.0", "0.10.0"), true);
  assert.equal(newerVersion("1.0.0", "0.99.99"), false);
  assert.equal(newerVersion("0.3.0", "0.3.0"), false);
  assert.equal(newerVersion("0.3.0", "0.3.1"), true);
});

test("cacheFile: the user's own cache folder on each system", () => {
  const home = path.resolve("home", "u");
  const xdg = path.resolve("xdg");
  const local = path.resolve("local");
  assert.equal(
    cacheFile({ XDG_CACHE_HOME: xdg }, "linux", () => home),
    path.join(xdg, "vulnradar", "update.json"),
  );
  assert.equal(
    cacheFile({}, "linux", () => home),
    path.join(home, ".cache", "vulnradar", "update.json"),
  );
  assert.equal(
    cacheFile({ LOCALAPPDATA: local }, "win32", () => home),
    path.join(local, "vulnradar", "update.json"),
  );
});

test("cacheFile: a relative folder is never used", () => {
  const home = path.resolve("home", "u");
  assert.equal(
    cacheFile({ XDG_CACHE_HOME: "cache" }, "linux", () => home),
    path.join(home, ".cache", "vulnradar", "update.json"),
  );
  // Without one it would land in the current folder, often a repository.
  assert.equal(cacheFile({}, "linux", () => ""), null);
});

test("cacheFile: an account with no home folder has no cache", () => {
  const none = () => {
    throw new Error("uv_os_homedir returned ENOENT");
  };
  assert.equal(cacheFile({}, "linux", none), null);
  const xdg = path.resolve("xdg");
  assert.equal(
    cacheFile({ XDG_CACHE_HOME: xdg }, "linux", none),
    path.join(xdg, "vulnradar", "update.json"),
  );
});

test("notice: with nowhere to remember an answer, nothing is asked", async () => {
  const asked = [];
  await updateNotice({
    current: "0.3.0",
    env: {},
    isTTY: true,
    file: null,
    fetch: async () => asked.push(1),
    write: () => assert.fail("nothing to say"),
  });
  assert.equal(asked.length, 0);
});

test("notice: nothing inside it can fail a run", async () => {
  const env = {
    get XDG_CACHE_HOME() {
      throw new Error("boom");
    },
  };
  // Not at a terminal, so the cache folder is never even looked up.
  await updateNotice({ current: "0.3.0", env, isTTY: false });
  await updateNotice({ current: "0.3.0", env, isTTY: true });
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-notice-"));
  try {
    await updateNotice({
      current: "0.3.0",
      env: {},
      isTTY: true,
      file: path.join(dir, "update.json"),
      now: NOW,
      fetch: async () => Response.json({ version: "0.4.0" }),
      write: () => {
        throw new Error("stderr closed");
      },
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("notice: a cache file that is a symbolic link is not written through", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "vulnradar-notice-link-"));
  try {
    const victim = path.join(dir, "victim.txt");
    const file = path.join(dir, "update.json");
    writeFileSync(victim, "ORIGINAL");
    try {
      symlinkSync(victim, file);
    } catch (err) {
      if (err.code !== "EPERM") throw err;
      t.skip("this account may not create symbolic links");
      return;
    }
    await updateNotice({
      current: "0.3.0",
      env: {},
      isTTY: true,
      now: NOW,
      file,
      write: () => {},
      fetch: async () => Response.json({ version: "0.4.0" }),
    });
    assert.equal(readFileSync(victim, "utf8"), "ORIGINAL");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
