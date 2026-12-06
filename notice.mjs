// Tells someone at a terminal that a newer version is on npm. It installs
// nothing, asks at most once a day, and stays quiet wherever a pipeline or a
// script is reading. Nothing it does can fail a run.
//
// Kept apart from vulnradar.mjs, which reads no file at all, so what this file
// reads can never reach a request.

import { mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { writeFileNoFollow } from "./write.mjs";

const REGISTRY = "https://registry.npmjs.org/vulnradar/latest";
const DAY_MS = 24 * 60 * 60 * 1000;
/** The longest a run waits for the registry, on the one run a day that asks. */
const WAIT_MS = 1500;
const VERSION = /^(\d+)\.(\d+)\.(\d+)$/;

/**
 * Any of these in the environment turns the notice off. The CI systems are
 * named one by one because a container can have a terminal and no `CI`.
 */
export const QUIET = [
  "CI",
  "GITHUB_ACTIONS",
  "GITLAB_CI",
  "BUILDKITE",
  "TEAMCITY_VERSION",
  "CODEBUILD_BUILD_ID",
  "TF_BUILD",
  "JENKINS_URL",
  "VULNRADAR_NO_UPDATE_CHECK",
  "NO_UPDATE_NOTIFIER",
];

/**
 * Where the answer is kept, or null when there is nowhere safe. Only an
 * absolute folder counts: a relative one would put the file in whatever folder
 * the run started in, usually a repository.
 */
export function cacheFile(env, platform = process.platform, home = homedir) {
  const given = [
    env.XDG_CACHE_HOME,
    platform === "win32" ? env.LOCALAPPDATA : undefined,
  ].find((folder) => folder && path.isAbsolute(folder));
  let root = given;
  if (!root) {
    // homedir() throws for an account with no home folder.
    try {
      const folder = home();
      if (!path.isAbsolute(folder)) return null;
      root = path.join(folder, ".cache");
    } catch {
      return null;
    }
  }
  return path.join(root, "vulnradar", "update.json");
}

/** Whether `latest` is a plain version number above `current`. */
export function newerVersion(current, latest) {
  const have = VERSION.exec(current);
  const found = typeof latest === "string" ? VERSION.exec(latest) : null;
  if (!have || !found) return false;
  for (let i = 1; i <= 3; i++) {
    const difference = Number(found[i]) - Number(have[i]);
    if (difference !== 0) return difference > 0;
  }
  return false;
}

function readCache(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

/** The registry's latest version, or null when it cannot be had in time. */
async function askRegistry(request) {
  try {
    const reply = await request(REGISTRY, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(WAIT_MS),
    });
    return reply.ok ? (await reply.json()).version : null;
  } catch {
    return null;
  }
}

/** Writes one line through `write` when a newer version exists. Never throws. */
export async function updateNotice(options) {
  try {
    await check(options);
  } catch {
    // A notice is not worth a failed run.
  }
}

async function check({
  current,
  json = false,
  env = process.env,
  isTTY = process.stderr.isTTY,
  now = Date.now(),
  file,
  fetch: request = fetch,
  write = (line) => console.error(line),
}) {
  if (json || !isTTY || QUIET.some((name) => env[name])) return;
  // Looked up only now, so a quiet run does nothing at all.
  if (file === undefined) file = cacheFile(env);
  if (!file) return;
  const cache = readCache(file);
  let latest = cache?.latest;
  // A time in the future is a clock that moved, not a recent check.
  const age = now - cache?.checkedAt;
  if (!(age >= 0 && age < DAY_MS)) {
    latest = (await askRegistry(request)) ?? latest;
    try {
      mkdirSync(path.dirname(file), { recursive: true });
      // A failed check is recorded too, so being offline costs one wait a day.
      writeFileNoFollow(file, JSON.stringify({ checkedAt: now, latest }));
    } catch {
      // Nowhere to remember it: the next run asks again.
    }
  }
  if (newerVersion(current, latest)) {
    write(
      `A newer vulnradar is available: ${latest} (this is ${current}). Run npx vulnradar@latest, or npm i -g vulnradar@latest.`,
    );
  }
}
