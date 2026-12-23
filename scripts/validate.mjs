import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { lintErc7730 } from "../src/lint.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const loadJson = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));

// 1. Clean descriptor -> PASS with 0 issues & byte-identical determinism.
const clean1 = lintErc7730(loadJson("fixtures/clean-descriptor.json"), "clean-descriptor.json");
const clean2 = lintErc7730(loadJson("fixtures/clean-descriptor.json"), "clean-descriptor.json");
assert.deepEqual(clean1, clean2, "Linter must be deterministic");
assert.equal(clean1.status, "PASS");
assert.equal(clean1.summary.total, 0, `Expected 0 issues, got: ${JSON.stringify(clean1.issues)}`);
console.log(`PASS clean-descriptor.json -> ${clean1.status} (0 issues)`);

// 2. Bad descriptor -> FAIL catching ALL 3 target bug classes.
const bad = lintErc7730(loadJson("fixtures/bad-descriptor.json"), "bad-descriptor.json");
assert.equal(bad.status, "FAIL");
const codes = new Set(bad.issues.map((i) => i.code));
for (const expected of [
  "MISSING_DEST_CHAIN_CONTEXT",
  "DUPLICATE_VISIBLE_ROW",
  "REVOKE_WORDING_AMBIGUITY"
]) {
  assert.ok(codes.has(expected), `Missing expected bug class ${expected}; got ${[...codes].join(", ")}`);
}
console.log(`PASS bad-descriptor.json -> ${bad.status} (critical=${bad.summary.critical} high=${bad.summary.high} codes=${[...codes].join(",")})`);

// 3. Built-in forbidden-string hygiene scan.
const forbidden = [
  /gmail\.com/i,
  /linkedin\.com/i,
  /¥99|99元|砖块儿|zhuankuai/i,
  /private[_-]?key\s*=\s*["'][^"']+["']/i,
  /\b(?:minor|under\s*18|未成年|teenager)\b/i
];
function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}
for (const file of walk(root)) {
  if (path.resolve(file) === fileURLToPath(import.meta.url)) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const re of forbidden) {
    assert.ok(!re.test(text), `Hygiene violation (${re}) in ${path.relative(root, file)}`);
  }
}
console.log("PASS hygiene scan -> CLEAN (0 forbidden hits)");
console.log("\nAll 3 ERC-7730 validation checks passed (0 dependencies).");
