// Supply-chain ratchet: every GitHub Actions `uses:` is pinned to a full commit SHA and names
// its release. Fleet rule: mule-fleet-docs jobs.md item 58. Keep this file byte-identical across
// the fleet; change it in every repo or none.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const files = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (/\.ya?ml$/.test(name)) files.push(path);
  }
};
for (const root of [".github/workflows", ".github/actions"]) if (existsSync(root)) walk(root);

const USES = /^\s*(?:-\s+)?uses:\s*(['"]?)([^'"\s#]+)\1\s*(#.*)?$/;
const PINNED = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;
const NAMED = /^#\s+v\d+(?:\.\d+\.\d+)?\b/;
const DIGEST = /^docker:\/\/\S+@sha256:[0-9a-f]{64}$/;

let seen = 0;
const unpinned = [];
for (const file of files) {
  readFileSync(file, "utf8")
    .split(/\r?\n/)
    .forEach((line, index) => {
      if (!/^\s*(?:-\s+)?uses:/.test(line)) return;
      seen += 1;
      const match = USES.exec(line);
      const ref = match?.[2] ?? "";
      const comment = (match?.[3] ?? "").trim();
      if (ref.startsWith("./")) return;
      if (ref.startsWith("docker://") ? DIGEST.test(ref) : PINNED.test(ref) && NAMED.test(comment)) return;
      unpinned.push(`${file}:${index + 1}: ${line.trim()}`);
    });
}

if (seen === 0) {
  console.error("check-action-pins: found no `uses:` lines under .github/; run it from the repo root.");
  process.exit(1);
}
if (unpinned.length > 0) {
  console.error(`check-action-pins: ${unpinned.length} action reference(s) not pinned to a full commit SHA with a "# vX.Y.Z" comment:`);
  for (const line of unpinned) console.error(`  ${line}`);
  process.exit(1);
}
console.log(`check-action-pins: all ${seen} action references are pinned.`);
