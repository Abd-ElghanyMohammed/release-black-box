import { test } from "node:test";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findingIdFor, formatRepro, parseFindingId, reproExitCode, runRepro } from "../src/repro.js";
import { buildFixtures } from "../src/fixtures.js";
import { readImageArchive } from "../src/archive.js";
import { makeRecord } from "../src/model.js";
import { which } from "../src/checks/run.js";
import { runCapa, pickCapaTargets } from "../src/checks/capa.js";
import { runBlint } from "../src/checks/blint.js";
import { cleanupMaterialized, materializeFilesystem } from "../src/checks/materialize.js";

/**
 * `rbx repro` is the falsifiability claim: a reader takes the id printed in a report and re-runs
 * exactly the check that produced it. These tests cover the id format, the paths where it must
 * refuse rather than guess, and - when the tools are installed - a real reproduction on the
 * fixtures.
 */

const TOOLS = process.env.RBX_TOOLS ? [process.env.RBX_TOOLS] : [];
const dir = mkdtempSync(join(tmpdir(), "rbx-repro-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
const archive = readImageArchive(fixtures.secrets, readFileSync(fixtures.secrets));
const record = makeRecord(archive, { service: "checkout-api", fixtureId: "repro", archiveName: "d.tar", archiveSha256: "x", baselineImageId: null });

function writeRaw(imageId: string, checks: unknown[]): string {
  const path = join(dir, "checks");
  mkdirSync(path, { recursive: true });
  writeFileSync(join(path, `${imageId.replace(/^sha256:/, "").slice(0, 12)}-raw.json`), JSON.stringify({ imageId, service: "checkout-api", generatedAt: "2026-12-23T00:00:00Z", tools: {}, checks }));
  return path;
}

function writeBundle(imageId: string, checks: { id: string; name: string; status: string; items: Record<string, unknown>[]; tool: string; version: string }[]): string {
  const path = join(dir, "checks");
  mkdirSync(path, { recursive: true });
  writeFileSync(
    join(path, `${imageId.replace(/^sha256:/, "").slice(0, 12)}.json`),
    JSON.stringify({
      imageId,
      service: "checkout-api",
      generatedAt: "2026-12-23T00:00:00Z",
      tools: {},
      checks: checks.map((c) => ({
        id: c.id,
        name: c.name,
        category: "inventory",
        status: c.status,
        summary: "fixture",
        tool: { name: c.tool, version: c.version, origin: "external" },
        startedAt: "2026-12-23T00:00:00Z",
        durationMs: 1,
        facts: { items: c.items, findings: c.items.length },
        evidence: [],
        inputs: [],
        outputs: [],
        notes: [],
      })),
    }),
  );
  return path;
}

test("a finding id round-trips, including a file path with colons in it", () => {
  const id = findingIdFor("capa-capabilities", "get hostname", "app/bin/checkout-agent", null);
  assert.equal(id, "capa-capabilities:get hostname:app/bin/checkout-agent:-");
  const parsed = parseFindingId(id);
  assert.deepEqual(parsed, { checkId: "capa-capabilities", ruleId: "get hostname", file: "app/bin/checkout-agent", offset: null });
  const withOffset = parseFindingId(findingIdFor("unblob-unpack", "gzip", "app/vendor/bundle.tar.gz", 0));
  assert.equal(withOffset?.offset, 0);
  assert.equal(parseFindingId("nonsense"), null);
});

test("a core check id is refused with an explanation instead of a guess", () => {
  const checks = writeBundle(record.imageId, [{ id: "grype-vulns", name: "Known vulnerabilities", status: "pass", items: [], tool: "grype", version: "0.124.0" }]);
  const r = runRepro({ findingId: "grype-vulns:CVE-2024-1:openssl:0", from: checks, archivePath: fixtures.secrets, toolsDirs: TOOLS });
  assert.equal(r.outcome, "cannot-run");
  assert.match(r.reasons.join(" "), /not one of the checks this command can re-run/);
  assert.equal(reproExitCode(r.outcome), 5);
});

test("an id that no bundle contains is refused, and says which id it looked for", () => {
  const checks = writeBundle(record.imageId, [{ id: "capa-capabilities", name: "Capability detection", status: "pass", items: [], tool: "capa", version: "10.0.0" }]);
  const r = runRepro({ findingId: "capa-capabilities:no such rule:app/bin/x:-", from: checks, archivePath: fixtures.secrets, toolsDirs: TOOLS });
  assert.equal(r.outcome, "cannot-run");
  assert.match(r.reasons.join(" "), /no bundle in .* contains no such rule/);
});

test("a missing archive is reported as missing, not as reproduced", () => {
  const checks = writeBundle(record.imageId, [
    {
      id: "capa-capabilities",
      name: "Capability detection",
      status: "pass",
      items: [{ rule: "get hostname", file: "app/bin/checkout-agent", severity: "medium", offset: null, address: "0x1", input_sha256: "abc" }],
      tool: "capa",
      version: "10.0.0",
    },
  ]);
  const r = runRepro({ findingId: "capa-capabilities:get hostname:app/bin/checkout-agent:-", from: checks, archivePath: join(dir, "nope.tar"), toolsDirs: TOOLS });
  assert.equal(r.outcome, "cannot-run");
  assert.match(r.reasons.join(" "), /is not here/);
});

test("the printed command can be pasted back", () => {
  const r = runRepro({ findingId: "grype-vulns:X:y:0", from: join(dir, "nothing"), archivePath: "img.tar", toolsDirs: [] });
  const lines = formatRepro(r);
  assert.match(lines[0]!, /^CANNOT REPRODUCE HERE/);
  assert.ok(lines.some((l) => l.includes("rbx repro 'grype-vulns:X:y:0' --archive img.tar")));
});

test("when capa is not installed the answer is 'cannot reproduce here', not a pass", { skip: which("capa", TOOLS) === null }, () => {
  // Same finding id, same bundle, but a PATH with no capa on it: the run must refuse with exit 4.
  const checks = writeBundle(record.imageId, [
    {
      id: "capa-capabilities",
      name: "Capability detection",
      status: "pass",
      items: [{ rule: "get hostname", file: "app/bin/checkout-agent", severity: "medium", offset: null, address: "0x1", input_sha256: "abc" }],
      tool: "capa",
      version: "10.0.0",
    },
  ]);
  const env = { ...process.env, PATH: "/usr/bin:/bin", RBX_TOOLS: "" };
  const proc = spawnSync(
    process.execPath,
    [join(process.cwd(), "dist", "src", "cli.js"), "repro", "capa-capabilities:get hostname:app/bin/checkout-agent:-", "--archive", fixtures.secrets, "--from", checks],
    { env, encoding: "utf8" },
  );
  // 5 = cannot run here (tool missing), 4 = the tool ran and the finding was absent. Never 0.
  assert.equal(proc.status, 5, proc.stdout + proc.stderr);
  assert.match(proc.stdout, /CANNOT REPRODUCE HERE/);
  assert.match(proc.stdout, /capa/);
  assert.match(proc.stdout, /not installed on this machine/);
});

test("a real finding on the fixtures reproduces exactly", { skip: which("capa", TOOLS) === null }, () => {
  // Produce a genuine bundle by running the check once, then reproduce one of its findings.
  const scan = materializeFilesystem(archive);
  const out = join(dir, "capa-out");
  let capa;
  let blint;
  try {
    blint = runBlint({ scanDir: scan.dir, outDir: join(out, "blint"), toolsDirs: TOOLS });
    capa = runCapa({
      scanDir: scan.dir,
      targets: pickCapaTargets(scan.dir, blint.findings.map((f: { file: string; severity: string; ruleId: string }) => ({ file: f.file, severity: f.severity, reason: `blint ${f.ruleId}` }))),
      rulesDir: join(process.cwd(), "re-pack", "rules", "capa"),
      outDir: join(out, "capa"),
      toolsDirs: TOOLS,
    });
  } finally {
    cleanupMaterialized(scan);
  }
  assert.ok(capa.findings.length > 0, "the fixture binary should produce capability findings");
  const first = capa.findings[0]!;
  const checks = writeRaw(record.imageId, [capa.check]);
  const r = runRepro({
    findingId: findingIdFor("capa-capabilities", first.ruleId, first.file, first.offset),
    from: checks,
    archivePath: fixtures.secrets,
    toolsDirs: TOOLS,
    capaRulesDir: join(process.cwd(), "re-pack", "rules", "capa"),
  });
  assert.equal(r.outcome, "reproduced", r.reasons.join("; "));
  assert.equal(r.current?.ruleId, first.ruleId);
  assert.equal(reproExitCode(r.outcome), 0);
});
