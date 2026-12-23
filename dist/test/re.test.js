import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseMalcontent, runMalcontent } from "../src/checks/malcontent.js";
import { runYara } from "../src/checks/yara.js";
import { runBlint } from "../src/checks/blint.js";
import { pickCapaTargets, runCapa } from "../src/checks/capa.js";
import { runUnblob, shannonEntropy } from "../src/checks/unblob.js";
import { buildTar } from "../src/tar.js";
import { gzipSync } from "node:zlib";
import { buildPolicyInput } from "../src/policyinput.js";
import { renderDashboard, dashboardReleasesFrom } from "../src/dashboard.js";
import { readImageArchive } from "../src/archive.js";
import { buildFixtures } from "../src/fixtures.js";
import { makeRecord } from "../src/model.js";
import { which } from "../src/checks/run.js";
/**
 * The RE pack: blint, YARA-X and malcontent. Two of the three tools exist in this environment;
 * malcontent has no Linux release, so its adapter is exercised against a fixture document and
 * must report blocked when the binary is absent. Nothing here runs an image.
 */
const TOOLS = process.env.RBX_TOOLS ? [process.env.RBX_TOOLS] : [];
const dir = mkdtempSync(join(tmpdir(), "rbx-re-"));
const scanDir = join(dir, "scan");
mkdirSync(scanDir, { recursive: true });
writeFileSync(join(scanDir, "hello.txt"), "hello rbx-demo-release world\n");
// --- malcontent -----------------------------------------------------------
test("malcontent parses the documented array shape", () => {
    const entries = parseMalcontent({
        files: [{ path: "/x/app/tool", risks: [{ rule: "shell/spawn", severity: "high", offset: 128 }] }],
    });
    assert.equal(entries.length, 1);
    assert.equal(entries[0].risk.rule, "shell/spawn");
});
test("malcontent also parses the map shape", () => {
    const entries = parseMalcontent({ files: { "/x/app/tool": { risks: [{ rule: "net/connect", severity: "medium" }] } } });
    assert.equal(entries.length, 1);
    assert.equal(entries[0].file, "/x/app/tool");
});
test("malcontent reports blocked, not pass, when the binary is absent", () => {
    const run = runMalcontent({ scanDir, outDir: join(dir, "mal"), toolsDirs: [] });
    assert.equal(run.check.status, "blocked");
    assert.match(run.check.summary, /not installed/);
    assert.match(run.check.notes.join(" "), /UNTESTED/);
});
test("malcontent builds findings from an injected fixture run, marked untested", () => {
    const run = runMalcontent({
        scanDir,
        outDir: join(dir, "mal-fixture"),
        runner: () => ({
            command: ["malcontent", "scan", scanDir, "--format", "json"],
            code: 0,
            stdout: JSON.stringify({ files: [{ path: join(scanDir, "hello.txt"), risks: [{ rule: "demo/rule", severity: "critical", offset: 6 }] }] }),
            stderr: "",
            durationMs: 1,
            timedOut: false,
        }),
    });
    assert.equal(run.check.status, "pass");
    assert.equal(run.findings.length, 1);
    assert.equal(run.findings[0].ruleId, "demo/rule");
    assert.equal(run.findings[0].offset, 6);
    assert.equal(run.findings[0].file, "hello.txt");
    assert.equal(run.check.facts.untestedAgainstRealBinary, true);
    assert.equal(run.check.facts.bySeverity.critical, 1);
});
// --- YARA-X ---------------------------------------------------------------
test("YARA without a rules folder is skipped, never passed", () => {
    const run = runYara({ scanDir, rulesDir: join(dir, "no-rules"), outDir: join(dir, "yara-none"), toolsDirs: TOOLS });
    assert.ok(["skipped", "blocked"].includes(run.check.status));
    if (run.check.status === "skipped")
        assert.match(run.check.summary, /no \.yar/);
});
test("YARA with rules matches and records the rules version", { skip: which("yr", TOOLS) === null }, () => {
    const rulesDir = join(dir, "rules");
    mkdirSync(rulesDir, { recursive: true });
    writeFileSync(join(rulesDir, "demo.yar"), 'rule demo_marker {\n strings:\n  $a = "rbx-demo-release" ascii\n condition:\n  $a\n}\n');
    const run = runYara({ scanDir, rulesDir, outDir: join(dir, "yara-run"), toolsDirs: TOOLS });
    assert.equal(run.check.status, "pass");
    assert.equal(run.findings.length, 1);
    assert.equal(run.findings[0].ruleId, "demo_marker");
    assert.equal(run.findings[0].file, "hello.txt");
    assert.match(String(run.check.facts.rulesVersion), /sha256:/);
});
test("YARA scans files in subdirectories, not just the top level", { skip: which("yr", TOOLS) === null }, () => {
    // Regression: `yr scan` is not recursive unless -r is passed, and an image filesystem is all
    // subdirectories. Without this, a rootfs full of matches reported "0 matches, pass".
    const nested = join(dir, "nested-scan");
    mkdirSync(join(nested, "etc", "rbx"), { recursive: true });
    writeFileSync(join(nested, "etc", "rbx", "agent.conf"), "release-channel=rbx-demo-release\n");
    const rulesDir = join(dir, "rules-nested");
    mkdirSync(rulesDir, { recursive: true });
    writeFileSync(join(rulesDir, "demo.yar"), 'rule demo_marker {\n strings:\n  $a = "rbx-demo-release" ascii\n condition:\n  $a\n}\n');
    const run = runYara({ scanDir: nested, rulesDir, outDir: join(dir, "yara-nested"), toolsDirs: TOOLS });
    assert.equal(run.check.status, "pass");
    assert.equal(run.findings.length, 1);
    assert.equal(run.findings[0].file, "etc/rbx/agent.conf");
});
// --- blint ----------------------------------------------------------------
test("blint reports blocked when the tool is absent", () => {
    const run = runBlint({ scanDir, outDir: join(dir, "blint-none"), toolsDirs: [join(dir, "empty-tools")] });
    if (which("blint", TOOLS) === null) {
        assert.equal(run.check.status, "blocked");
    }
    else {
        assert.ok(["pass", "skipped", "error"].includes(run.check.status));
    }
});
test("blint with no binary in the image is skipped, not an error and not a pass", { skip: which("blint", TOOLS) === null }, () => {
    // Regression: blint writes findings.json only when it had a unit to analyse. A text-only
    // image produced "no findings.json" and was reported as a tool error.
    const textOnly = join(dir, "text-only");
    mkdirSync(join(textOnly, "etc"), { recursive: true });
    writeFileSync(join(textOnly, "etc", "x.conf"), "hello\n");
    const run = runBlint({ scanDir: textOnly, outDir: join(dir, "blint-text-only"), toolsDirs: TOOLS });
    assert.equal(run.check.status, "skipped");
    assert.match(run.check.summary, /no analysable binary/);
    assert.equal(run.check.coverage?.attempted, 0);
});
test("blint analyses the ELF in the fixtures and reports coverage", { skip: which("blint", TOOLS) === null }, () => {
    const fixtures = buildFixtures(join(dir, "fixtures-blint"));
    const archive = readImageArchive(fixtures.a, readFileSync(fixtures.a));
    const scan = join(dir, "blint-fixture-root");
    mkdirSync(join(scan, "app", "bin"), { recursive: true });
    for (const node of archive.files.values()) {
        if (!node.content || !node.path.startsWith("/app/bin/"))
            continue;
        writeFileSync(join(scan, node.path.slice(1)), node.content, { mode: 0o755 });
    }
    const run = runBlint({ scanDir: scan, outDir: join(dir, "blint-fixture"), toolsDirs: TOOLS });
    assert.equal(run.check.status, "pass");
    assert.equal(run.check.coverage?.attempted, 1);
    assert.equal(run.check.coverage?.analysed, 1);
    assert.ok(run.findings.length >= 1);
    assert.equal(run.findings[0].file, "app/bin/checkout-agent");
});
// --- policy input ---------------------------------------------------------
test("the RE pack is optional and the policy document says whether it ran", () => {
    const fixtures = buildFixtures(join(dir, "fixtures"));
    const archive = readImageArchive(fixtures.a, readFileSync(fixtures.a));
    const record = makeRecord(archive, { service: "checkout-api", fixtureId: "re", archiveName: "a.tar", archiveSha256: "x", baselineImageId: null });
    const off = buildPolicyInput({
        record,
        bundle: undefined,
        comparison: undefined,
        vulnDiff: undefined,
        vulns: { total: 0, critical: 0, high: 0, dbBuilt: null, dbAgeDays: null },
        secrets: [],
        sbomComponents: null,
    });
    assert.equal(off.policy.re_pack, false);
    assert.equal(off.checks.binaries.status, "absent");
    const on = buildPolicyInput({
        record,
        bundle: undefined,
        comparison: undefined,
        vulnDiff: undefined,
        vulns: { total: 0, critical: 0, high: 0, dbBuilt: null, dbAgeDays: null },
        secrets: [],
        sbomComponents: null,
        rePack: true,
    });
    assert.equal(on.policy.re_pack, true);
    assert.equal(on.checks.yara.matches, 0);
    assert.equal(on.checks.capabilities.untested, false);
});
// --- capa ------------------------------------------------------------------
test("capa picks only binaries another check flagged, worst first", () => {
    const dir2 = mkdtempSync(join(tmpdir(), "rbx-capa-pick-"));
    for (const f of ["a", "b", "c"])
        writeFileSync(join(dir2, f), "x");
    const targets = pickCapaTargets(dir2, [
        { file: "a", severity: "info", reason: "blint CHECK_ABI_FLOOR" },
        { file: "b", severity: "critical", reason: "blint CHECK_NX" },
        { file: "b", severity: "high", reason: "blint CHECK_PIE" },
        { file: "missing", severity: "critical", reason: "blint CHECK_NX" },
    ], 2);
    assert.equal(targets.length, 2);
    assert.equal(targets[0].file, "b", "the critical target comes first");
    assert.match(targets[0].reason, /CHECK_NX/, "the worst reason is kept for the target");
    assert.equal(targets[1].file, "a");
});
test("capa reports blocked, not pass, when the tool is absent", () => {
    const run = runCapa({ scanDir, targets: [], rulesDir: join(dir, "no-rules"), outDir: join(dir, "capa-none"), toolsDirs: [join(dir, "empty-tools")] });
    if (which("capa", TOOLS) === null) {
        assert.equal(run.check.status, "blocked");
        assert.match(run.check.summary, /not installed/);
        assert.equal(run.check.facts.untestedAgainstRealBinary, true);
    }
    else {
        // capa is installed on this host, so the "absent" path cannot be exercised here; the rules
        // check still decides, and nothing may be reported as a pass without rules.
        assert.ok(["blocked", "skipped"].includes(run.check.status));
    }
});
test("capa with a binary but no rules is blocked, never a clean pass", { skip: which("capa", TOOLS) === null }, () => {
    const run = runCapa({
        scanDir,
        targets: [{ file: "hello.txt", reason: "test" }],
        rulesDir: join(dir, "no-capa-rules"),
        outDir: join(dir, "capa-norules"),
        toolsDirs: TOOLS,
    });
    assert.equal(run.check.status, "blocked");
    assert.match(run.check.summary, /no rule files/);
});
// --- unblob ----------------------------------------------------------------
test("unblob reports blocked, not pass, when the tool is absent", () => {
    const run = runUnblob({ scanDir, outDir: join(dir, "unblob-none"), toolsDirs: [join(dir, "empty-tools")] });
    if (which("unblob", TOOLS) === null) {
        assert.equal(run.check.status, "blocked");
        assert.match(run.check.summary, /not installed/);
    }
    else {
        assert.notEqual(run.check.status, "blocked");
    }
});
test("entropy is measured in bits per byte and a random buffer scores high", () => {
    const flat = Buffer.alloc(4096, 0x41);
    assert.equal(shannonEntropy(flat), 0);
    const random = Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 37 + 11) % 256));
    assert.ok(shannonEntropy(random) > 7.5, `expected high entropy, got ${shannonEntropy(random)}`);
});
test("unblob extracts a nested archive and reports the handler per container", { skip: which("unblob", TOOLS) === null }, () => {
    const root = join(dir, "unblob-root");
    mkdirSync(join(root, "app", "vendor"), { recursive: true });
    writeFileSync(join(root, "app", "vendor", "bundle.tar.gz"), gzipSync(buildTar([{ name: "inside.txt", type: "file", mode: 0o644, size: 0, content: Buffer.from("inner\n") }])));
    const run = runUnblob({ scanDir: root, outDir: join(dir, "unblob-run"), toolsDirs: TOOLS, minFileBytes: 64 });
    assert.equal(run.check.status, "pass");
    const handlers = run.check.facts.handlers;
    assert.ok(handlers.includes("gzip"), `expected the gzip handler, got ${handlers.join(",")}`);
    assert.ok(handlers.includes("tar"), `expected the tar handler inside the gzip, got ${handlers.join(",")}`);
    assert.ok(run.findings.some((f) => f.ruleId === "gzip" && f.file === join("app", "vendor", "bundle.tar.gz")));
});
test("the dashboard says the provenance key is pinned and not a Sigstore trust root", () => {
    // Wording is part of the product here: a pass against a pinned local key must never read as
    // "we verified who built this".
    const fixturesA = buildFixtures(join(dir, "fixtures-prov"));
    const archiveA = readImageArchive(fixturesA.a, readFileSync(fixturesA.a));
    const recordA = makeRecord(archiveA, { service: "checkout-api", fixtureId: "prov", archiveName: "a.tar", archiveSha256: "x", baselineImageId: null });
    const html = renderDashboard({
        service: "checkout-api",
        generatedAt: "2026-12-23T00:00:00Z",
        releases: dashboardReleasesFrom({
            records: new Map([[recordA.imageId, recordA]]),
            bundles: new Map(),
            vulnData: new Map(),
            secrets: new Map(),
            secretsBlocking: false,
        }),
        environments: [],
        deployments: [],
        tools: {},
        limits: [],
    });
    assert.match(html, /Pinned local key, not a Sigstore trust root/);
    assert.match(html, /does not prove who built it/);
});
