# vc-security-advisories

Security advisories (VCSA) and public security rule packs for Virto Commerce: which platform and module releases are affected by a vulnerability and which release fixes it on each release line (Stable 14, 15, 16 and Edge).

The [Security Posture](https://github.com/VirtoCommerce/vc-module-security-posture) module reads this repository on every installation (the system source **Virto Commerce security advisories**, checked every hour). When an installed release is affected, it opens a finding that says which component to update (the platform or a module), who updates it, and the release of the installation's own line that fixes it.

**To report a vulnerability, contact Virto Commerce at <https://help.virtocommerce.com/>.** Don't open a public issue for an undisclosed vulnerability.

## What is here

| Path | What |
|---|---|
| `advisories/osv/VCSA-YYYY-NNNN.json` | One advisory in [OSV](https://ossf.github.io/osv-schema/) format: the component's NuGet package, one range per release line, the fixed release of each line |
| `packs/` | Public rule packs (VC Rule Pack v1) |
| `index.json` | What installations read: the packs and the advisories |
| `withdrawn.json` | Ids of advisories taken out of `advisories/osv`; they're never given to another vulnerability |
| `lines.json` | The supported release lines; their versions come from the Stable bundles in [vc-modules](https://github.com/VirtoCommerce/vc-modules/tree/master/bundles) |
| `tools/vcsa.mjs` | Creates and checks advisories |
| `tools/build-feed.mjs` | Builds the signed feed for installations that can't read GitHub |
| `.claude/skills/register-advisory` | Claude Code skill: registers a fix from a Jira key or pull request |

## An advisory

```json
{
  "id": "VCSA-2026-0001",
  "aliases": ["CVE-…", "GHSA-…"],
  "summary": "One plain sentence of the impact",
  "details": "Who is affected, what an attacker could do, what to do",
  "affected": [
    {
      "package": { "ecosystem": "NuGet", "name": "VirtoCommerce.Platform.Core" },
      "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "3.1040.0" }, { "fixed": "3.1076.26" }] }],
      "database_specific": { "virtoModuleId": "platform", "line": "Stable 16", "severity": "high" }
    }
  ],
  "references": [{ "type": "FIX", "url": "https://github.com/VirtoCommerce/vc-platform/pull/…" }]
}
```

* **One `affected` entry per line.** Each line's range starts right after the previous line (Stable 15 from 3.1008.0, Stable 16 from 3.1040.0, Edge from 3.1077.0), so every version is covered and an installation is sent to the fix of its own line. An installation between two lines is sent to the next line's fix.
* **`package`** is what installations load: `VirtoCommerce.Platform.Core` for the platform, the module's Core package for a module (`VirtoCommerce.CatalogModule.Core`).
* **`aliases`** link a library's vulnerability to the platform or module release that ships the fixed library. An installation that runs a vulnerable library (found through OSV or GitHub Advisories) is told which platform or module release fixes it on its line.
* No `fixed` in a line's range: that line has no fixed release yet; the installation is told to contact Virto Commerce. Such an open range ends where the same package's next line starts, so the newer lines keep their own fixes.

## The process

From a fixed vulnerability to the installations that run it:

1. **Fix.** The fix is merged into `dev` (Edge) and backported to the supported `support/*` branches (Stable lines), and released. For a third-party library the fix is a dependency update; note its GHSA/CVE in the commit message.
2. **Register.** An advisory is written for it: which component (the platform or a module), the first release with the fix on each line, and the GHSA/CVE ids if a library caused it. With Claude Code: `/register-advisory <Jira key or PR URL>` (see [below](#with-claude-code)); by hand: **Register advisory** in Actions. Either way it ends in a pull request with the release-line table.
3. **Review and merge.** Publishing discloses the vulnerability, so a person checks the texts (impact in plain words, no exploit details), the severity and the lines, then merges.
4. **Installations.** Security Posture checks this repository every hour. An installation on an affected release gets a finding: "Update the platform 3.1107.0 → 3.1112.0", with this advisory; a line without a fix gets "contact Virto Commerce".
5. **A fix that ships later.** A line that was left without a fix gets its release with **Add fixed releases** (or `/register-advisory` again); the finding changes from "contact Virto Commerce" to the version to update to.
6. **Verify.** After the update, the next scan closes the finding.

## With Claude Code

The skill [`.claude/skills/register-advisory`](.claude/skills/register-advisory/SKILL.md) does steps 2 and 5. In a Claude Code session in this repository:

```text
/register-advisory VCST-7273
/register-advisory https://github.com/VirtoCommerce/vc-platform/pull/3200
```

Claude reads the Jira issue (if an Atlassian connector is connected) and the pull requests, finds the fix commit on `dev` and on each `support/*` branch, takes the first release tag that contains it on every line, checks that the release is published on GitHub and NuGet and listed in the Stable bundles, drafts the texts and the severity, writes the record with `tools/vcsa.mjs` (new, or `fix` for an advisory already published), validates it and opens a pull request. It asks when a line's status is unclear, and it never merges: you review and merge.

Needs: `gh` signed in with read access to the VirtoCommerce repositories and write access to this one, Node 20+, and `git`.

## Register an advisory by hand

After a security fix is released on Edge and backported:

1. **Actions › Register advisory › Run workflow.** Fill in the component (`platform` or the module id), the summary, the details, the severity and the fixed release per line, for example `Stable 14=3.1007.34,Stable 15=3.1039.25,Stable 16=3.1076.26,Edge=3.1108.0`. Write `-` for a line that isn't affected; leave a line out (or the whole field empty) while it has no fix, and add the versions when the fixes ship. Add the CVE/GHSA ids when a library caused it.
2. The workflow writes `advisories/osv/VCSA-YYYY-NNNN.json`, lists it in `index.json` and opens a pull request with a table: each line's current release (from the Stable bundles and NuGet) and whether it is affected.
3. Review and merge. Installations pick it up within an hour. The signed feed is rebuilt on merge.

The same from a terminal: `node tools/vcsa.mjs new --component platform --summary "…" --details "…" --severity high --fixed "Stable 16=3.1076.26,Edge=3.1108.0"`, then `node tools/vcsa.mjs validate`.

## When the fix ships later

An advisory registered while a line had no fix gets the fixed releases when they ship:

1. **Actions › Add fixed releases › Run workflow.** Give the advisory id, the fixed release per line (for example `Stable 14=3.1007.35,Stable 15=3.1039.26,Stable 16=3.1076.28,Edge=3.1112.0`) and the link to the fix.
2. The workflow sets those versions in the advisory, updates `modified` and opens a pull request with the release-line table: each line's current release should now read "fixed".
3. Review and merge. Within an hour installations on an affected release are told which release of their line fixes it.

The same from a terminal: `node tools/vcsa.mjs fix --id VCSA-2026-0016 --fixed "Stable 16=3.1076.28,Edge=3.1112.0" --reference https://github.com/VirtoCommerce/vc-platform/pull/3200`.

## Checks

`Validate` runs on every pull request and on `main`:

* every advisory is valid, named after its id and listed in `index.json`;
* ranges are in order, and every `fixed` release is published on NuGet;
* a table per advisory: each supported line's current release, affected or not, and its fix.

## Signed feed

`Publish signed feed` builds a feed (TUF roles signed with ECDSA P-256) from `main` and publishes it on GitHub Pages: `https://virtocommerce.github.io/vc-security-advisories/feed/`. It runs on every merge and every day, because `timestamp.json` expires after 2 days. It needs the repository secret `FEED_SIGNING_KEY`; installations add a **Feed** source with that URL and the key id the workflow prints as the trusted key.

## Release lines

`lines.json` lists the supported lines. When a new Stable is cut, add it (its bundle folder in vc-modules); when support of a line ends, remove it.
