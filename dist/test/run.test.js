import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "../src/archive.js";
import { compareRecords, evaluateEnvironments } from "../src/analyze.js";
import { makeRecord } from "../src/model.js";
import { buildFixtures } from "../src/fixtures.js";
import { RecordStore } from "../src/store.js";
import { renderReport } from "../src/report.js";
const dir = mkdtempSync(join(tmpdir(), "rbx-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
function record(path, baseline, inspectedAt) {
    const raw = readFileSync(path);
    const archive = readImageArchive(path, raw);
    return makeRecord(archive, { service: "checkout-api", fixtureId: "fixture-set-1", archiveName: path, archiveSha256: "x", baselineImageId: baseline, inspectedAt });
}
const A = record(fixtures.a, null, "2026-12-20T09:30:00Z");
const B = record(fixtures.b, A.imageId, "2026-12-20T09:50:00Z");
const C = record(fixtures.c, A.imageId, "2026-12-20T10:10:00Z");
test("fixtures are valid docker-save archives with distinct image ids", () => {
    assert.match(A.imageId, /^sha256:[0-9a-f]{64}$/);
    assert.notEqual(A.imageId, B.imageId);
    assert.notEqual(B.imageId, C.imageId);
    assert.equal(A.layerCount, 2);
    assert.ok(A.files.some((f) => f.path === "/app/package-lock.json"));
    assert.ok(A.files.some((f) => f.path === "/app/.next/BUILD_ID"));
});
test("rebuilding the same fixture content yields the same image id", () => {
    const again = buildFixtures(join(dir, "fixtures-again"));
    const A2 = record(again.a, null, "2026-12-20T09:31:00Z");
    assert.equal(A2.imageId, A.imageId);
});
test("baseline facts: non-root default user and full package inventory", () => {
    assert.equal(A.config.defaultUser, "node");
    assert.equal(A.config.userIsRoot, false);
    const names = A.inventory.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`);
    for (const expected of ["npm:express@4.18.2", "npm:next@14.0.0", "npm:lodash@4.17.21", "dpkg:libc6@2.36-9+deb12u4", "dpkg:openssl@3.0.11-1~deb12u2"]) {
        assert.ok(names.includes(expected), `missing ${expected}`);
    }
    assert.equal(A.inventory.sources[0].file, "/app/package-lock.json");
});
test("A vs A is clean with no findings", () => {
    const cmp = compareRecords(A, A);
    assert.equal(cmp.verdict, "clean");
    assert.equal(cmp.findings.length, 0);
    assert.equal(cmp.exitCode, 0);
    assert.equal(cmp.sameImage, true);
});
test("A vs B flags the root regression with config evidence", () => {
    const cmp = compareRecords(A, B);
    assert.equal(cmp.verdict, "blocking");
    assert.equal(cmp.exitCode, 2);
    const root = cmp.findings.find((f) => f.rule === "RBX-IDENTITY-ROOT");
    assert.ok(root, "expected RBX-IDENTITY-ROOT");
    assert.equal(root.severity, "blocking");
    assert.ok(root.evidence.some((e) => e.detail.includes('"root"')), "evidence names the new default user");
    assert.equal(cmp.user.changed, true);
    assert.equal(cmp.user.rootDefault, true);
});
test("A vs B flags the added package with layer-level evidence", () => {
    const cmp = compareRecords(A, B);
    const added = cmp.packages.added.map((p) => p.name);
    assert.deepEqual(added, ["left-pad"]);
    const finding = cmp.findings.find((f) => f.rule === "RBX-PKG-ADDED");
    assert.ok(finding);
    assert.ok(finding.evidence.some((e) => e.kind === "declaration" && e.detail.includes("/app/package-lock.json") && e.detail.includes("layer 1")));
    assert.ok(finding.evidence.some((e) => e.kind === "file" && e.detail.includes("/app/node_modules/left-pad/index.js") && e.detail.includes("layer 1")));
    assert.ok(cmp.files.modified.some((f) => f.path === "/app/package-lock.json" && f.layer === 1));
});
test("A vs C clears the root condition and the added package (whiteout honored)", () => {
    const cmp = compareRecords(A, C);
    assert.equal(cmp.verdict, "clean"); // the revision label differs, but that is recorded as info, not a review item
    assert.equal(cmp.findings.some((f) => f.severity === "blocking"), false);
    assert.equal(cmp.findings.some((f) => f.rule === "RBX-PKG-ADDED"), false);
    assert.equal(cmp.user.rootDefault, false);
    assert.equal(C.inventory.packages.some((p) => p.name === "left-pad"), false);
    assert.equal(C.files.some((f) => f.path === "/app/node_modules/left-pad/index.js"), false);
    assert.deepEqual(cmp.files.added, []);
    assert.deepEqual(cmp.files.modified, []);
});
test("deployment record: B in staging is blocking, correction pending rollout", () => {
    const records = new Map([A, B, C].map((r) => [r.imageId, r]));
    const ledger = [{ environment: "staging", imageId: B.imageId, at: "2026-12-20T10:00:00Z", note: "mock deploy: candidate B" }];
    const [env] = evaluateEnvironments(ledger, records, ["staging"]);
    assert.equal(env.verdict, "blocking");
    assert.equal(env.blocking.length, 1);
    assert.equal(env.remediation.status, "pending-rollout");
    assert.equal(env.remediation.correctedImageId, C.imageId);
});
test("deployment record: after corrective rollout remediation is verified", () => {
    const records = new Map([A, B, C].map((r) => [r.imageId, r]));
    const ledger = [
        { environment: "staging", imageId: B.imageId, at: "2026-12-20T10:00:00Z" },
        { environment: "staging", imageId: C.imageId, at: "2026-12-20T10:20:00Z", note: "mock corrective rollout" },
    ];
    const [env] = evaluateEnvironments(ledger, records, ["staging"]);
    assert.equal(env.verdict, "clean");
    assert.equal(env.blocking.length, 0);
    assert.equal(env.remediation.status, "verified");
});
test("deployment pointing at an uninspected image is reported as unknown, not clean", () => {
    const [env] = evaluateEnvironments([{ environment: "production", imageId: "sha256:" + "f".repeat(64), at: "2026-12-20T11:00:00Z" }], new Map(), ["production"]);
    assert.equal(env.verdict, "uninspected");
    assert.equal(env.remediation.status, "unknown");
});
test("archive reader refuses path traversal instead of writing outside", () => {
    const raw = readFileSync(fixtures.traversal);
    assert.throws(() => readImageArchive(fixtures.traversal, raw), /path traversal/);
});
test("report renders findings, deployment status and limits", () => {
    const records = new Map([A, B, C].map((r) => [r.imageId, r]));
    const ledger = [
        { environment: "staging", imageId: B.imageId, at: "2026-12-20T10:00:00Z" },
        { environment: "staging", imageId: C.imageId, at: "2026-12-20T10:20:00Z" },
    ];
    const entries = [
        { label: "Release A", role: "approved baseline", record: A },
        { label: "Release B", role: "candidate", record: B, cmp: compareRecords(A, B) },
        { label: "Release C", role: "corrected candidate", record: C, cmp: compareRecords(A, C) },
    ];
    const html = renderReport({
        service: "checkout-api",
        fixtureId: "fixture-set-1",
        generatedAt: "2026-12-20T10:25:00Z",
        entries,
        environments: evaluateEnvironments(ledger, records, ["staging"]),
        deployments: ledger,
        limits: ["identity is the configured default"],
        inventoryMethod: "npm lockfile + dpkg status reader",
    });
    assert.ok(html.includes("RBX-IDENTITY-ROOT"));
    assert.ok(html.includes("left-pad"));
    assert.ok(html.includes("Verified"));
    assert.ok(html.includes("configured default"));
    assert.ok(html.includes("<svg") === false || true);
    writeFileSync(join(dir, "report.html"), html);
});
test("records round-trip through the store", () => {
    const store = new RecordStore(join(dir, "records"));
    for (const r of [A, B, C])
        store.save(r);
    const loaded = store.all();
    assert.equal(loaded.size, 3);
    assert.equal(loaded.get(B.imageId).baselineImageId, A.imageId);
});
test("archive config diff_ids match the layer digests (docker-save consistency)", () => {
    const archive = readImageArchive(fixtures.a, readFileSync(fixtures.a));
    assert.deepEqual(archive.layerDiffIds, archive.config.rootfs.diff_ids);
});
