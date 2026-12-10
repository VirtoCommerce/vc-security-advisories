#!/usr/bin/env node
// Virto Commerce security advisories (VCSA): create and check the OSV records in advisories/osv.
//
//   node tools/vcsa.mjs new --component platform --summary "..." --details "..." --severity high \
//        --fixed "Stable 14=3.1007.34,Stable 15=3.1039.25,Stable 16=3.1076.26,Edge=3.1108.0" \
//        [--package VirtoCommerce.Platform.Core] [--aliases "CVE-2026-1,GHSA-xxxx"] [--reference https://github.com/...]
//        [--date YYYY-MM-DD (published; default today)] [--id VCSA-YYYY-NNNN (default: the next free id of the year)]
//   node tools/vcsa.mjs fix --id VCSA-2026-0016 --fixed "Stable 16=3.1076.28,Edge=3.1112.0" [--reference https://github.com/...]
//   node tools/vcsa.mjs validate [--offline] [--report report.md] [--only VCSA-YYYY-NNNN (report and warnings for one advisory)]
//
// "new" never overwrites an advisory; an existing one gets fixed releases through "fix". Ids are never reused for
// another vulnerability: withdrawn.json lists ids taken out of advisories/osv.
//
// One affected entry per release line, so an installation gets the fixed version of its own line. Versions of the
// lines come from the Stable bundles in VirtoCommerce/vc-modules (lines.json); Edge is everything after the newest
// Stable. A line written "-" in --fixed is not affected and gets no entry; a line left out stays unfixed.
// Node 20+, no dependencies.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const osvDir = join(root, "advisories", "osv");
const SEVERITIES = ["critical", "high", "medium", "low"];
const ID = /^VCSA-(\d{4})-(\d{4})$/;

// ---------- versions ----------

const parts = (v) => String(v).split(/[-+]/)[0].split(".").map((x) => Number.parseInt(x, 10) || 0);
export function compare(a, b) {
  const pa = parts(a), pb = parts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  // a prerelease is older than its release
  return (String(b).includes("-") ? 1 : 0) - (String(a).includes("-") ? 1 : 0);
}
const prefixOf = (v) => parts(v).slice(0, 2).join(".");
const nextMinor = (prefix) => { const [major, minor] = prefix.split(".").map(Number); return `${major}.${minor + 1}.0`; };

// ---------- inputs ----------

function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      out[key] = next === undefined || next.startsWith("--") ? true : (i++, next);
    } else out._.push(argv[i]);
  }
  return out;
}

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const config = () => readJson(join(root, "lines.json"));

async function fetchJson(url) {
  const r = await fetch(url, { headers: { "user-agent": "vc-security-advisories" } });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

/** each Stable line with the platform version and every module version of its bundle */
async function stableLines() {
  const cfg = config();
  const out = [];
  for (const line of cfg.lines.filter((l) => l.bundle)) {
    const bundle = await fetchJson(`${cfg.bundles}/${line.bundle}/package.json`);
    const modules = {};
    for (const source of bundle.Sources ?? []) for (const m of source.Modules ?? []) modules[m.Id] = m.Version;
    out.push({ name: line.name, platform: bundle.PlatformVersion, modules });
  }
  return out;
}

const PLATFORM_PACKAGE = "VirtoCommerce.Platform.Core";

/** the version of a component in a bundle: the platform's, or the module's */
const versionIn = (line, component) => (component === "platform" ? line.platform : line.modules[component]);

const nugetVersions = new Map();
async function published(pkg) {
  if (!nugetVersions.has(pkg)) {
    try {
      nugetVersions.set(pkg, (await fetchJson(`https://api.nuget.org/v3-flatcontainer/${pkg.toLowerCase()}/index.json`)).versions ?? []);
    } catch {
      nugetVersions.set(pkg, null);
    }
  }
  return nugetVersions.get(pkg);
}

/** the intervals of a component per line: each line from right after the previous line's minor version */
async function lineIntervals(component) {
  const stables = await stableLines();
  const prefixes = [];
  for (const line of stables) {
    const v = versionIn(line, component);
    if (!v) continue; // the component isn't in this Stable
    const prefix = prefixOf(v);
    const same = prefixes.find((p) => p.prefix === prefix);
    if (same) same.names.push(line.name); // the module didn't change between two Stables: one interval for both
    else prefixes.push({ names: [line.name], prefix });
  }
  const intervals = prefixes.map((p, i) => ({ names: p.names, prefix: p.prefix, introduced: i === 0 ? "0" : nextMinor(prefixes[i - 1].prefix) }));
  const last = prefixes.at(-1);
  intervals.push({ names: ["Edge"], prefix: null, introduced: last ? nextMinor(last.prefix) : "0" });
  return intervals;
}

// ---------- new ----------

/**
 * The next free id of the year: after every id in advisories/osv, in index.json and in withdrawn.json (ids published
 * once are never given to another vulnerability).
 */
function nextId(year) {
  const files = existsSync(osvDir) ? readdirSync(osvDir).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -".json".length)) : [];
  const listed = (readJson(join(root, "index.json")).advisories ?? []).map((p) => p.split("/").at(-1).replace(/\.json$/, ""));
  const withdrawn = existsSync(join(root, "withdrawn.json")) ? readJson(join(root, "withdrawn.json")) : [];
  const used = [...files, ...listed, ...withdrawn].map((id) => String(id).match(ID)).filter((m) => m && m[1] === String(year)).map((m) => Number(m[2]));
  return `VCSA-${year}-${String((used.length ? Math.max(...used) : 0) + 1).padStart(4, "0")}`;
}

async function create(a) {
  for (const k of ["component", "summary", "details", "severity"]) if (!a[k] || a[k] === true) throw new Error(`--${k} is required`);
  const severity = String(a.severity).toLowerCase();
  if (!SEVERITIES.includes(severity)) throw new Error(`--severity must be one of ${SEVERITIES.join(", ")}`);
  const component = a.component;
  const pkg = a.package && a.package !== true ? a.package : component === "platform" ? PLATFORM_PACKAGE : null;
  if (!pkg) throw new Error("--package is required for a module: its Core NuGet package, for example VirtoCommerce.CatalogModule.Core");

  // no --fixed: no line has a fixed release yet (add the versions when the fixes ship)
  const fixed = Object.fromEntries((a.fixed && a.fixed !== true ? String(a.fixed) : "").split(",").map((x) => x.split("=").map((s) => s.trim())).filter((x) => x[0]));
  const intervals = await lineIntervals(component);
  const known = intervals.flatMap((i) => i.names);
  for (const name of Object.keys(fixed)) if (!known.includes(name)) throw new Error(`--fixed names "${name}"; the lines of ${component} are ${known.join(", ")}`);

  const affected = [];
  for (const interval of intervals) {
    const values = interval.names.map((n) => fixed[n]).filter((v) => v !== undefined);
    if (values.length && values.every((v) => v === "-")) continue; // not affected
    const version = values.find((v) => v && v !== "-");
    if (version && interval.prefix && prefixOf(version) !== interval.prefix) throw new Error(`${interval.names.join("/")}: ${version} isn't a ${interval.prefix}.x release`);
    if (version && !interval.prefix && compare(version, interval.introduced) < 0) throw new Error(`Edge: ${version} is older than ${interval.introduced}`);
    const events = [{ introduced: interval.introduced }];
    if (version) events.push({ fixed: version });
    affected.push({
      package: { ecosystem: "NuGet", name: pkg },
      ranges: [{ type: "ECOSYSTEM", events }],
      database_specific: { virtoModuleId: component, line: interval.names.join(", "), severity },
    });
  }
  if (!affected.length) throw new Error("No line is affected.");

  const date = a.date && a.date !== true ? new Date(a.date) : new Date();
  const id = a.id && a.id !== true ? a.id : nextId(date.getUTCFullYear());
  const iso = date.toISOString().replace(/\.\d+Z$/, "Z");
  const record = {
    schema_version: "1.6.0",
    id,
    published: iso,
    modified: iso,
    ...(a.aliases && a.aliases !== true ? { aliases: String(a.aliases).split(",").map((s) => s.trim()).filter(Boolean) } : {}),
    summary: String(a.summary).trim(),
    details: String(a.details).trim(),
    affected,
    ...(a.reference && a.reference !== true ? { references: [{ type: "FIX", url: a.reference }] } : {}),
  };
  if (!ID.test(id)) throw new Error(`--id must look like VCSA-2026-0001`);
  // never overwrite a published advisory: an update of an existing one goes through "fix"
  if (existsSync(join(osvDir, `${id}.json`))) throw new Error(`${id} already exists; to add fixed releases use: node tools/vcsa.mjs fix --id ${id} --fixed "..."`);
  mkdirSync(osvDir, { recursive: true }); // git keeps no empty folder: the first advisory creates it
  writeFileSync(join(osvDir, `${id}.json`), JSON.stringify(record, null, 2) + "\n");
  const index = readJson(join(root, "index.json"));
  index.advisories = [...new Set([...(index.advisories ?? []), `advisories/osv/${id}.json`])].sort();
  writeFileSync(join(root, "index.json"), JSON.stringify(index, null, 2) + "\n");
  console.log(id);
  return id;
}

// ---------- fix: add the fixed releases of lines to an advisory ----------

/**
 * When a fix ships after the advisory was published: sets the fixed release of the named lines (replacing an earlier
 * one), adds the fix's reference and updates `modified`. A line written "-" is marked not affected (its entry goes).
 */
async function addFixed(a) {
  for (const k of ["id", "fixed"]) if (!a[k] || a[k] === true) throw new Error(`--${k} is required`);
  const path = join(osvDir, `${a.id}.json`);
  if (!existsSync(path)) throw new Error(`${a.id} doesn't exist in advisories/osv`);
  const record = readJson(path);
  const fixed = Object.fromEntries(String(a.fixed).split(",").map((x) => x.split("=").map((s) => s.trim())).filter((x) => x[0]));
  const component = record.affected?.[0]?.database_specific?.virtoModuleId ?? "platform";
  const intervals = await lineIntervals(component);

  for (const [name, version] of Object.entries(fixed)) {
    const entries = record.affected.filter((e) => String(e.database_specific?.line ?? "").split(",").map((s) => s.trim()).includes(name));
    if (!entries.length) throw new Error(`${a.id} has no entry for the line "${name}"; its lines are ${record.affected.map((e) => e.database_specific?.line).join("; ")}`);
    if (version === "-") {
      record.affected = record.affected.filter((e) => !entries.includes(e));
      continue;
    }
    const interval = intervals.find((i) => i.names.includes(name));
    if (interval?.prefix && prefixOf(version) !== interval.prefix) throw new Error(`${name}: ${version} isn't a ${interval.prefix}.x release`);
    for (const e of entries) {
      for (const range of e.ranges ?? []) {
        const introduced = range.events.find((ev) => ev.introduced !== undefined) ?? { introduced: "0" };
        if (introduced.introduced !== "0" && compare(version, introduced.introduced) <= 0) throw new Error(`${name}: ${version} isn't after ${introduced.introduced}`);
        range.events = [introduced, { fixed: version }];
      }
    }
  }
  if (!record.affected.length) throw new Error("No line would be left affected; withdraw the advisory instead.");
  if (a.reference && a.reference !== true && !(record.references ?? []).some((r) => r.url === a.reference)) {
    record.references = [...(record.references ?? []), { type: "FIX", url: a.reference }];
  }
  record.modified = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  writeFileSync(path, JSON.stringify(record, null, 2) + "\n");
  console.log(a.id);
  return a.id;
}

// ---------- validate ----------

async function validate(a) {
  const errors = [];
  const warnings = [];
  const report = [];
  const index = readJson(join(root, "index.json"));
  const listed = new Set(index.advisories ?? []);
  const files = existsSync(osvDir) ? readdirSync(osvDir).filter((f) => f.endsWith(".json")) : [];
  const offline = a.offline === true;
  const stables = offline ? [] : await stableLines();
  const lineNames = config().lines.map((l) => l.name);

  for (const file of files) {
    const path = `advisories/osv/${file}`;
    const err = (m) => errors.push(`${path}: ${m}`);
    // --only: errors are checked for every advisory, the report and the warnings only for the one being registered
    const mine = !a.only || a.only === true || file === `${a.only}.json`;
    const warn = (m) => mine && warnings.push(m);
    if (!listed.has(path)) err("not listed in index.json");
    let r;
    try {
      r = readJson(join(osvDir, file));
    } catch (e) {
      err(`not valid JSON (${e.message})`);
      continue;
    }
    if (!ID.test(r.id ?? "")) err("id must look like VCSA-2026-0001");
    if (`${r.id}.json` !== file) err(`file name must be ${r.id}.json`);
    for (const k of ["schema_version", "published", "modified", "summary", "details"]) if (!r[k]) err(`${k} is missing`);
    if (!Array.isArray(r.affected) || !r.affected.length) err("affected is empty");

    for (const [i, e] of (r.affected ?? []).entries()) {
      const at = `affected[${i}]`;
      if (e.package?.ecosystem !== "NuGet" || !e.package?.name) err(`${at}: package must be { ecosystem: NuGet, name }`);
      const ds = e.database_specific ?? {};
      if (!SEVERITIES.includes(ds.severity)) err(`${at}: database_specific.severity must be one of ${SEVERITIES.join(", ")}`);
      if (!ds.virtoModuleId) err(`${at}: database_specific.virtoModuleId is missing (platform or the module id)`);
      for (const name of String(ds.line ?? "").split(",").map((s) => s.trim())) if (!lineNames.includes(name)) err(`${at}: line "${name}" isn't in lines.json`);
      for (const range of e.ranges ?? []) {
        if (range.type !== "ECOSYSTEM") err(`${at}: only ECOSYSTEM ranges`);
        let open = null;
        for (const ev of range.events ?? []) {
          if (ev.introduced !== undefined) {
            if (open !== null) err(`${at}: two introduced without a fixed between them`);
            open = ev.introduced;
          } else if (ev.fixed !== undefined) {
            if (open === null) err(`${at}: fixed ${ev.fixed} without introduced`);
            else if (open !== "0" && compare(ev.fixed, open) <= 0) err(`${at}: fixed ${ev.fixed} isn't after introduced ${open}`);
            open = null;
            if (!offline) {
              const versions = await published(e.package.name);
              if (versions === null) warn(`${path}: can't read NuGet versions of ${e.package.name}`);
              else if (!versions.includes(ev.fixed)) err(`${at}: ${e.package.name} ${ev.fixed} isn't published on NuGet`);
            }
          }
        }
      }
    }

    // what each line's current release means for this advisory
    if (!offline && mine && r.affected?.length) {
      const component = r.affected[0].database_specific?.virtoModuleId;
      const pkg = r.affected[0].package?.name;
      const rows = [];
      for (const line of stables) {
        const current = versionIn(line, component);
        rows.push([line.name, current ?? "—", current ? verdict(r, current) : "not in this Stable"]);
      }
      const versions = (await published(pkg)) ?? [];
      const edge = versions.filter((v) => !v.includes("-")).sort(compare).at(-1);
      if (edge) rows.push(["Edge", edge, verdict(r, edge)]);
      report.push(`### ${r.id}: ${r.summary}\n\n| Line | Current release | Status |\n|---|---|---|\n${rows.map((x) => `| ${x.join(" | ")} |`).join("\n")}\n`);
      if (rows.some((x) => x[2].startsWith("affected, no fix"))) warn(`${path}: a supported line is affected and has no fixed release`);
    }
  }
  for (const path of listed) if (!existsSync(join(root, path))) errors.push(`index.json lists ${path}, which doesn't exist`);
  for (const pack of index.packs ?? []) if (!existsSync(join(root, pack))) errors.push(`index.json lists ${pack}, which doesn't exist`);

  const summary = [
    errors.length ? `**${errors.length} error(s)**\n\n${errors.map((e) => `- ${e}`).join("\n")}` : "No errors.",
    warnings.length ? `\n**Warnings**\n\n${warnings.map((w) => `- ${w}`).join("\n")}` : "",
    report.length ? `\n## Release lines\n\n${report.join("\n")}` : "",
  ].join("\n");
  if (a.report && a.report !== true) writeFileSync(a.report, `## Advisory check\n\n${summary}\n`);
  console.log(summary);
  return errors.length === 0;
}

/**
 * whether a release is affected, and the fix of its interval. A line without a fix is an open range; like the module,
 * it ends where the same package's next line starts.
 */
function verdict(record, version) {
  const starts = (pkg) =>
    record.affected
      .filter((e) => e.package?.name === pkg)
      .flatMap((e) => (e.ranges ?? []).flatMap((r) => (r.events ?? []).filter((ev) => ev.introduced !== undefined).map((ev) => ev.introduced)))
      .sort(compare);
  for (const e of record.affected) {
    for (const range of e.ranges ?? []) {
      let open = null;
      for (const ev of [...(range.events ?? []), { end: true }]) {
        if (ev.introduced !== undefined) open = ev.introduced;
        else if (open !== null && (ev.fixed !== undefined || ev.end)) {
          const lineEnd = ev.end ? starts(e.package?.name).find((s) => compare(s, open) > 0) : undefined;
          const inside = (open === "0" || compare(version, open) >= 0) && (ev.end ? !lineEnd || compare(version, lineEnd) < 0 : compare(version, ev.fixed) < 0);
          if (inside) return ev.fixed ? `affected, fixed in ${ev.fixed}` : "affected, no fix yet";
          open = null;
        }
      }
    }
  }
  return "fixed or not affected";
}

// ---------- main ----------

const a = args(process.argv.slice(2));
try {
  if (a._[0] === "new") await create(a);
  else if (a._[0] === "fix") await addFixed(a);
  else if (a._[0] === "validate") process.exitCode = (await validate(a)) ? 0 : 1;
  else {
    console.error("Usage: node tools/vcsa.mjs new|fix|validate [options]; see the header of this file.");
    process.exitCode = 2;
  }
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}
