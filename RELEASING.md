# Releasing

Publishing a GitHub release for a tag `vX.Y.Z` runs
[`release.yml`](https://github.com/VulnRadar/vulnradar-cli/blob/main/.github/workflows/release.yml),
which publishes that tag to npm as `vulnradar` with provenance. No npm token is
stored anywhere.

## Repository settings, once

A release runs `release.yml` as it is in the tagged commit, so the checks in
that file catch mistakes but cannot stop someone with write access from tagging
a changed copy of it. These settings can:

- **A tag ruleset on `v*`** that restricts creating, updating and deleting tags,
  with only repository admins able to bypass it.
- **A branch ruleset on `main`** that requires a pull request and the checks
  `CLI`, `Secret scan`, `Workflow lint` and `Dependency review`, and blocks
  force pushes.
- **An environment named `npm`** (Settings > Environments), limited to tags
  matching `v*`. Adding a required reviewer makes every publish wait for an
  approval.

## Each release

1. In a pull request, set `version` in `package.json` and in
   `package-lock.json` (`npm version X.Y.Z --no-git-tag-version` does both) and
   turn the changelog's **Unreleased** heading into `## X.Y.Z - YYYY-MM-DD`.
   Merge it.
2. Wait for CI to pass on `main`.
3. For the first release from this repository, set up the publisher on npmjs.com
   now (below).
4. Tag the merged commit with a signed tag and publish the release:

   ```
   git switch main
   git pull --ff-only
   git tag -s vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   gh release create vX.Y.Z --verify-tag --title "vX.Y.Z" --notes-file notes.md
   ```

   The release's title is the tag and nothing else. `notes.md` is that
   version's whole section of `CHANGELOG.md`, without its heading. The
   changelog stays in the repository too, because people who install from npm
   do not see GitHub releases.

5. Watch the **Release** workflow. It refuses a tag that does not match
   `package.json` and the changelog, is not on `main`, has a high or critical
   advisory open (`npm audit`), or has no green CI run.

A release marked as a pre-release publishes nothing. Editing it into a full
release does not start the workflow: delete it and publish a new one.

## Trusting this repository on npmjs.com, once

Do this when the first release is ready to publish, not before: npm expires a
new publisher that has not completed a successful publish **within 2 days**.

On npmjs.com, open the `vulnradar` package, then **Settings**, then the trusted
publisher section.

1. If a publisher for `VulnRadar/vulnradar.dev` is listed, delete it. An
   existing connection cannot be edited.
2. Add a **GitHub Actions** publisher with exactly these values. All fields are
   case-sensitive.

   | Field                 | Value                                    |
   | --------------------- | ---------------------------------------- |
   | Organization or user  | `VulnRadar`                              |
   | Repository            | `vulnradar-cli`                          |
   | Workflow filename     | `release.yml`                            |
   | Environment name      | `npm`                                    |
   | Allowed actions       | allow direct publishing (`npm publish`)  |

   Leave `npm dist-tag` off. `npm stage publish` is always allowed, and is not
   enough on its own: the workflow runs `npm publish`.

npm does not check the values when you save them. A mistake shows up as a failed
publish.

After the first successful publish, set the package's **Publishing access** to
**Require two-factor authentication and disallow tokens**, and revoke any npm
token that could publish it.

## If the release fails

First check whether the version reached npm: `npm view vulnradar@X.Y.Z version`.

- **It did not, and the setting on npmjs.com is wrong** (an authentication
  error): delete the publisher, add it again, and re-run the failed job.
- **It did not, and the fix is in this repository:** delete the GitHub release
  and the tag, merge the fix, and start again from step 2.
- **It did:** leave the tag alone. Fix it in a new version.

## After a release

A finished workflow is not proof. Check that npm serves the version, that its
page shows provenance from this repository, and that it runs:

```
npm view vulnradar version
npx vulnradar@latest --version
```

## Rolling back

A published version cannot be replaced. Point `latest` back at the last good
version, warn anyone who pinned the bad one, and release a fix under a new
number:

```
npm dist-tag add vulnradar@<good-version> latest
npm deprecate vulnradar@<bad-version> "Broken release, use <good-version>."
```
