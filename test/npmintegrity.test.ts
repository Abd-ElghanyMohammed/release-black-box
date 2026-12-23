import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { editDistance, readLockfile, runNpmIntegrity } from "../src/checks/npmintegrity.js";

/**
 * Package integrity is the check that has to be believable in both directions: it must catch a
 * package that came from somewhere else, and it must not call a package verified when it only
 * read a lockfile entry. These fixtures are synthetic projects - no network, no real packages.
 */

const root = mkdtempSync(join(tmpdir(), "rbx-npm-"));
const popular = join(root, "popular.txt");
writeFileSync(popular, "express\nlodash\nreact\nleft-pad\n");

const INTEGRITY = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const OTHER = "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==";

interface Pkg {
  name: string;
  version?: string;
  integrity?: string | null;
  resolved?: string | null;
  installed?: boolean;
  installedVersion?: string;
  scripts?: Record<string, string>;
}

let n = 0;
function project(pkgs: Pkg[], opts: { lockfileVersion?: number } = {}): string {
  const dir = join(root, `p${++n}`);
  mkdirSync(dir, { recursive: true });
  const packages: Record<string, unknown> = { "": { name: "demo", version: "1.0.0" } };
  for (const p of pkgs) {
    packages[`node_modules/${p.name}`] = {
      version: p.version ?? "1.0.0",
      integrity: p.integrity === undefined ? INTEGRITY : p.integrity,
      resolved: p.resolved === undefined ? `https://registry.npmjs.org/${p.name}/-/${p.name}-1.0.0.tgz` : p.resolved,
    };
  }
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "demo", lockfileVersion: opts.lockfileVersion ?? 3, packages }, null, 2));
  for (const p of pkgs) {
    if (p.installed === false) continue;
    const d = join(dir, "node_modules", p.name);
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, "package.json"), JSON.stringify({ name: p.name, version: p.installedVersion ?? p.version ?? "1.0.0", scripts: p.scripts ?? {} }));
  }
  return dir;
}

function rules(findings: { ruleId: string }[]): string[] {
  return findings.map((f) => f.ruleId).sort();
}

test("a clean project passes with full coverage and no findings", async () => {
  const dir = project([{ name: "express" }, { name: "left-pad" }]);
  const { check, findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), []);
  assert.equal(check.status, "pass");
  assert.equal(check.coverage?.attempted, 2);
  assert.equal(check.coverage?.analysed, 2);
  assert.match(check.summary, /2 package\(s\) in the lockfile, 2 verified/);
  assert.equal(check.facts.registryMode, "off (offline)");
});

test("a tampered hash is caught only in registry mode, and is critical", async () => {
  const dir = project([{ name: "express" }]);
  const offline = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.equal(offline.findings.length, 0, "offline cannot see a tampered tarball and must not pretend to");

  const online = await runNpmIntegrity({
    projectDir: dir,
    outDir: join(dir, "out2"),
    popularListPath: popular,
    registry: true,
    fetchPublishedIntegrity: async () => OTHER,
  });
  assert.deepEqual(rules(online.findings), ["NPM_REGISTRY_MISMATCH"]);
  assert.equal(online.findings[0]!.severity, "critical");
  assert.equal(online.check.status, "fail");
  assert.match(online.findings[0]!.detail, /lockfile integrity for express@1\.0\.0 is sha512-A+== but the registry publishes sha512-B+==/);
  assert.equal(online.check.facts.registryMode, "on (network)");
});

test("registry mode passes when the published integrity matches", async () => {
  const dir = project([{ name: "express" }]);
  const r = await runNpmIntegrity({
    projectDir: dir,
    outDir: join(dir, "out"),
    popularListPath: popular,
    registry: true,
    fetchPublishedIntegrity: async () => INTEGRITY,
  });
  assert.deepEqual(rules(r.findings), []);
  assert.equal(r.check.status, "pass");
});

test("a resolved URL that is not the public registry is a finding, and the package is blocked not verified", async () => {
  const dir = project([{ name: "evil", resolved: "https://mirror.example.com/evil/-/evil-1.0.0.tgz" }]);
  const { check, findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_FOREIGN_SOURCE"]);
  assert.equal(findings[0]!.severity, "high");
  assert.match(findings[0]!.detail, /mirror\.example\.com/);
  assert.equal(check.coverage?.analysed, 0);
  assert.equal(check.coverage?.failed.length, 1);
  assert.equal(check.status, "fail");
});

test("a git dependency is a finding too", async () => {
  const dir = project([{ name: "g", resolved: "git+https://github.com/someone/g.git#main" }]);
  const { findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.ok(rules(findings).includes("NPM_FOREIGN_SOURCE"));
});

test("a package with no integrity value is a finding", async () => {
  const dir = project([{ name: "loose", integrity: null }]);
  const { check, findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_NO_INTEGRITY"]);
  assert.equal(check.coverage?.analysed, 0);
});

test("an installed package missing from the lockfile is a finding", async () => {
  const dir = project([{ name: "express" }]);
  mkdirSync(join(dir, "node_modules", "surprise"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "surprise", "package.json"), JSON.stringify({ name: "surprise", version: "9.9.9" }));
  const { findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_NOT_IN_LOCKFILE"]);
  assert.match(findings[0]!.detail, /no lockfile entry pins it/);
});

test("install scripts are flagged at medium, separately from integrity", async () => {
  const dir = project([{ name: "express", scripts: { postinstall: "node ./payload.js" } }]);
  const { check, findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_INSTALL_SCRIPT"]);
  assert.equal(findings[0]!.severity, "medium");
  assert.equal(check.coverage?.analysed, 1, "an install script does not stop the integrity check from verifying");
});

test("a near-miss name is flagged, a popular name is not", async () => {
  const dir = project([{ name: "expresss" }, { name: "lodash" }]);
  const { findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_NEAR_MISS_NAME"]);
  assert.match(findings[0]!.detail, /expresss is 1 edit\(s\) from the popular package express/);
});

test("a version that does not match the lockfile is a finding", async () => {
  const dir = project([{ name: "express", version: "1.0.0", installedVersion: "2.0.0" }]);
  const { findings } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.deepEqual(rules(findings), ["NPM_VERSION_MISMATCH"]);
});

test("a package that is not installed is skipped, not verified", async () => {
  const dir = project([{ name: "express" }, { name: "left-pad", installed: false }]);
  const { check } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.equal(check.coverage?.analysed, 1);
  assert.equal(check.coverage?.skipped.length, 1);
  assert.match(check.summary, /1 blocked|1 not installed/);
});

test("no lockfile means blocked, never a pass", async () => {
  const dir = join(root, "empty");
  mkdirSync(dir, { recursive: true });
  const { check } = await runNpmIntegrity({ projectDir: dir, outDir: join(dir, "out"), popularListPath: popular });
  assert.equal(check.status, "blocked");
  assert.match(check.summary, /no package-lock\.json/);
});

test("lockfile v1 trees are read too", () => {
  const dir = join(root, "v1");
  mkdirSync(dir, { recursive: true });
  const lock = join(dir, "package-lock.json");
  writeFileSync(
    lock,
    JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        express: { version: "4.0.0", integrity: INTEGRITY, resolved: "https://registry.npmjs.org/express/-/express-4.0.0.tgz" },
        nested: { version: "1.0.0", dependencies: { left: { version: "2.0.0", integrity: INTEGRITY, resolved: "https://registry.npmjs.org/left/-/left-2.0.0.tgz" } } },
      },
    }),
  );
  const entries = readLockfile(lock);
  assert.deepEqual(entries.map((e) => `${e.name}@${e.version}`), ["express@4.0.0", "nested@1.0.0", "left@2.0.0"]);
});

test("edit distance is bounded and correct", () => {
  assert.equal(editDistance("express", "expresss"), 1);
  assert.equal(editDistance("lodash", "lodahs"), 2);
  assert.equal(editDistance("react", "vue"), 3);
  assert.equal(editDistance("a", "abcdefgh"), 3);
});
