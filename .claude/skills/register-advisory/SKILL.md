---
name: register-advisory
description: Register a Virto Commerce security fix as a VCSA advisory in this repository, or add the fixed releases to an advisory already published. Use when asked to register, publish or update an advisory for a Jira key (VCST-1234), a pull request, a commit or a GHSA/CVE ("register VCST-7273", "/register-advisory https://github.com/VirtoCommerce/vc-platform/pull/3200"). Finds the first release with the fix on every release line (Stable 14/15/16, Edge) from git tags, NuGet and the Stable bundles, writes the record with tools/vcsa.mjs, validates it and opens a pull request. Never merges.
---

# Register a security advisory

Input: a Jira key, one or more pull-request URLs, a commit, or a GHSA/CVE id. Output: a pull request in this repository with the new or updated `advisories/osv/VCSA-*.json` and the release-line table. A person reviews and merges it: publishing an advisory discloses the vulnerability to every installation, so **never merge, never push to `main`, never close or edit other pull requests**.

Work in a scratch folder for clones (the session's scratchpad or `$TMPDIR`), never inside this repository.

## 1. Understand the fix

1. **Jira** (if an Atlassian connector is available): read the issue for what was wrong, who could exploit it, and the linked pull requests. Without a connector, ask for the pull-request URLs or search commits: `gh search commits --owner VirtoCommerce "<KEY>" --json repository,sha,commit`.
2. **Pull requests**: `gh pr view <url> --json title,body,mergeCommit,baseRefName,files`. Note every repository and branch the fix was merged into: `dev` (Edge) and the `support/<major.minor>` branches (Stable backports). Backports are usually separate pull requests or commits with the same key in the message.
3. **The cause:**
   * **Virto's own code**: the advisory's package is the component's own (platform: `VirtoCommerce.Platform.Core`; module: its Core package, see step 2).
   * **A third-party library** (a dependency bump): collect the GHSA ids from the commit messages and PR, and look up their CVEs: `gh api "/advisories?ghsa_id=<GHSA>" --jq '.[0].cve_id'`. They go into `aliases`: installations that run the vulnerable library are linked to the platform/module release that ships the fixed one. The package is still the component's own (`VirtoCommerce.Platform.Core` for the platform).

## 2. Component and package

* Platform (`VirtoCommerce/vc-platform`): `--component platform`, no `--package`.
* Module (`VirtoCommerce/vc-module-*`): the module id from `src/*.Web/module.manifest` (`<id>`), and the Core package installations load, usually `VirtoCommerce.<Name>Module.Core`. Check it exists on NuGet: `curl -s https://api.nuget.org/v3-flatcontainer/<package lowercase>/index.json`. A module without a Core package on NuGet: use the assembly name its `bin` folder has (for example `VirtoCommerce.AdminAngularJs.Web`).

## 3. The first release with the fix on each line

`lines.json` lists the supported lines; their versions come from the Stable bundles (`https://raw.githubusercontent.com/VirtoCommerce/vc-modules/master/bundles/vNN/package.json`: `PlatformVersion`, and each module's `Version`).

1. Clone without file contents: `git clone --filter=blob:none --no-checkout https://github.com/VirtoCommerce/<repo>.git <scratch>/<repo>`, then `git -C <scratch>/<repo> fetch --tags`.
2. For each line find the fix commit on its branch and the first release tag that contains it:
   * **Stable N**: the branch is `support/<major.minor of the line's version in bundle vN>` (platform Stable 16 → `support/3.1076`). `git log origin/support/3.1076 --format=%H --grep "<KEY>"` (or the PR's merge commit), then `git tag --contains <sha> --sort=v:refname | grep '^3\.1076\.' | head -1`.
   * **Edge**: branch `dev` (some modules use `main`/`master`). The first tag after the newest Stable's minor (platform: ≥ 3.1077.0) that contains the commit. A dev release tag points at the fix commit itself; the `3.x.0` commit after it is only the version bump.
3. **Released?** A tag isn't enough: the release must be published. `gh release view <tag> -R VirtoCommerce/<repo>` and the version on NuGet (`.../index.json` above). Not released yet: leave the line out of `--fixed` (it stays "no fix yet") and say so in your summary.
4. **Not affected?** If the vulnerable code or dependency never was on a line (check the file at the line's latest tag: `git show <tag>:<path>`), write that line as `-`. If unsure, ask: "affected, no fix" sends installations to Virto Commerce; "not affected" says nothing.

## 4. The texts

* `summary`: one plain sentence of the impact for the people running the store ("…could make the platform stop responding"). No exploit details, no internal names, no Jira keys or internal URLs (the repository is public).
* `details`: 2–4 sentences: who is affected (which installations, which setting or permission), what an attacker could do, what to do ("update the platform to the fixed release of your line"). For a library: name the library and the fixed library version.
* `severity`: `critical` (anonymous takeover, data of all customers), `high` (privilege escalation, authenticated data leak, denial of service of the store), `medium` (needs an unusual permission or setting), `low`. Say why in your summary to the user.
* `reference`: the public pull request with the fix (Edge's, or the first one).

## 5. New advisory or an update

Search first: `grep -l "<GHSA or PR url or key phrase>" advisories/osv/*.json`.

* **Already published** (same vulnerability): add the fixed releases:
  `node tools/vcsa.mjs fix --id VCSA-YYYY-NNNN --fixed "Stable 14=3.1007.35,Stable 15=3.1039.26,Stable 16=3.1076.28,Edge=3.1112.0" --reference <url>`
* **New**:
  `node tools/vcsa.mjs new --component platform --severity high --summary "…" --details "…" --fixed "Stable 14=…,Stable 15=…,Stable 16=…,Edge=…" [--aliases "GHSA-…,CVE-…"] [--package …] --reference <url> --date <publishedAt of the first fixed release, YYYY-MM-DD>`

Then `node tools/vcsa.mjs validate --report report.md`. It must say "No errors". In the release-line table, every line you gave a fixed release must read "fixed or not affected" for its current release; a line still affected must be one you meant to leave without a fix.

## 6. Pull request

```bash
git switch -c advisory/<id>-<short-name> origin/main
git add advisories index.json
git commit -m "<id>: <summary>"
git push -u origin HEAD
gh pr create --base main --title "<id>: <summary>" --body-file <body>
```

The body: what was fixed (in plain words), the table "line → first fixed release → how you checked it (tag, release, NuGet)", lines left without a fix and why, the severity and why, then the `validate` report, then a review checklist (texts safe to publish, severity, lines). End with the attribution line your environment asks for.

Delete `report.md`. Don't merge. Tell the user the PR link, the fixed releases per line, anything you weren't sure about, and that installations pick it up within an hour after merge (Security › Rules › Sources › Virto Commerce security advisories › Check now, then Scan now, to see it at once).
