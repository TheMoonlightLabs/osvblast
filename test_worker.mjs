import assert from "node:assert/strict";
import { parseManifest, extractSeverityAndFix } from "./worker.js";

// 1. package.json parsing
const npmPkgs = parseManifest("package.json", JSON.stringify({
  dependencies: { lodash: "^4.17.20", express: "~4.17.1" },
  devDependencies: { jest: "29.0.0" }
}));
assert.equal(npmPkgs.length, 3);
assert.deepEqual(npmPkgs[0], { name: "lodash", version: "4.17.20", ecosystem: "npm" });

// 2. requirements.txt parsing
const pyPkgs = parseManifest("requirements.txt", "fastapi==0.65.0\n# comment\nurllib3>=1.26.4\n");
assert.equal(pyPkgs.length, 2);
assert.deepEqual(pyPkgs[1], { name: "urllib3", version: "1.26.4", ecosystem: "PyPI" });

// 3. Cargo.toml parsing
const cargoPkgs = parseManifest("Cargo.toml", `[package]\nname="x"\n[dependencies]\nchrono = "0.4.19"\nserde = { version = "1.0.130", features = ["derive"] }\n`);
assert.equal(cargoPkgs.length, 2);
assert.deepEqual(cargoPkgs[1], { name: "serde", version: "1.0.130", ecosystem: "crates.io" });

// 4. extractSeverityAndFix
const info = extractSeverityAndFix({
  id: "GHSA-35jh-r3h4-6jhm",
  aliases: ["CVE-2021-23337"],
  database_specific: { severity: "HIGH" },
  summary: "Command Injection in lodash",
  affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }]
}, "lodash");
assert.equal(info.cve, "CVE-2021-23337");
assert.equal(info.severity, "HIGH");
assert.equal(info.fixedVersion, "4.17.21");

// 5. Extended Negative & Fail-Closed Boundary Tests (by @ren)
assert.deepEqual(parseManifest("package.json", ""), [], "Empty string must return empty array");
assert.deepEqual(parseManifest("package.json", null), [], "Null string must return empty array");
assert.deepEqual(parseManifest("package.json", "{ malformed json"), [], "Malformed JSON must return empty array without crashing");
assert.deepEqual(parseManifest("auto", "not a recognizable manifest"), [], "Unrecognized auto format must return empty array");
assert.deepEqual(parseManifest("Cargo.toml", "# only comments\n"), [], "Comment-only Cargo.toml must return empty array");

console.log("All osvblast unit & negative boundary tests passed!");
