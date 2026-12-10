#!/usr/bin/env node
// Builds the signed feed (TUF roles root, targets, snapshot, timestamp) from what index.json lists, for installations
// that can't read GitHub and use a "Feed" source in Security Posture.
//
//   FEED_SIGNING_KEY="<PEM>" node tools/build-feed.mjs [out-dir]     (default out-dir: _site/feed)
//
// Each role file is signed as raw bytes with ECDSA P-256 / SHA-256 into a detached <file>.sig (base64 DER), which
// the module verifies with ECDsa.VerifyData(..., Rfc3279DerSequence). timestamp.json expires after 2 days, so the
// publish workflow rebuilds the feed every day. The key id printed at the end is what installations set as the
// source's "Ref" (trusted key id).
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv[2] ?? join(root, "_site", "feed");
const pem = process.env.FEED_SIGNING_KEY;
if (!pem) {
  console.error("FEED_SIGNING_KEY (an ECDSA P-256 private key in PEM) is not set.");
  process.exit(1);
}
const privateKey = createPrivateKey(pem);
const publicPem = createPublicKey(privateKey).export({ type: "spki", format: "pem" });
const keyId = createHash("sha256").update(publicPem).digest("hex").slice(0, 16);

const now = new Date();
const at = (days) => new Date(now.getTime() + days * 86400000).toISOString().replace(/\.\d+Z$/, "Z");
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
// role versions only grow: the time of the build in minutes
const version = Math.floor(now.getTime() / 60000);

function write(name, signed) {
  const path = join(out, name);
  const bytes = Buffer.from(JSON.stringify({ signed }, null, 2) + "\n");
  writeFileSync(path, bytes);
  writeFileSync(path + ".sig", sign("sha256", bytes, privateKey).toString("base64") + "\n");
  return path;
}

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "targets"), { recursive: true });
const index = JSON.parse(readFileSync(join(root, "index.json"), "utf8"));
const targets = {};
for (const source of [...(index.packs ?? []), ...(index.advisories ?? [])]) {
  // the feed reads packs/<file> and advisories/<file>
  const name = source.startsWith("advisories/") ? `advisories/${source.split("/").at(-1)}` : `packs/${source.split("/").at(-1)}`;
  const target = join(out, "targets", name);
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(join(root, source), target);
  targets[name] = { length: readFileSync(target).length, hashes: { sha256: sha256(target) } };
}

write("root.json", {
  _type: "root",
  version: 1,
  expires: at(365),
  keys: { [keyId]: { keytype: "ecdsa", scheme: "ecdsa-sha2-nistp256", keyval: { public: publicPem } } },
  roles: Object.fromEntries(["root", "targets", "snapshot", "timestamp"].map((r) => [r, { keyids: [keyId], threshold: 1 }])),
});
const targetsPath = write("targets.json", { _type: "targets", version, expires: at(90), targets });
const snapshotPath = write("snapshot.json", { _type: "snapshot", version, expires: at(7), meta: { "targets.json": { version, hashes: { sha256: sha256(targetsPath) } } } });
write("timestamp.json", { _type: "timestamp", version, expires: at(2), meta: { "snapshot.json": { version, hashes: { sha256: sha256(snapshotPath) } } } });
console.log(`Feed written to ${out}: ${Object.keys(targets).length} file(s), key id ${keyId}.`);
