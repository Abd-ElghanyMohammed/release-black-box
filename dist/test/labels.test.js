import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "../src/archive.js";
import { buildFixtures } from "../src/fixtures.js";
import { makeRecord } from "../src/model.js";
import { compareRecords, diffLabel, evaluateEnvironments } from "../src/analyze.js";
import { renderReport } from "../src/report.js";
import { renderDashboard, dashboardReleasesFrom } from "../src/dashboard.js";
/**
 * Regression: an artifact that adds files but has no blocking difference must not be shown
 * as "No archive differences". This is the exact visible state that was wrong on the report
 * page for Release D, which ships two extra files.
 */
const dir = mkdtempSync(join(tmpdir(), "rbx-labels-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
function record(path, baseline, at) {
    const archive = readImageArchive(path, readFileSync(path));
    return makeRecord(archive, { service: "checkout-api", fixtureId: "fixture-set-1", archiveName: path, archiveSha256: "x", baselineImageId: baseline, inspectedAt: at });
}
const A = record(fixtures.a, null, "2026-12-20T09:30:00Z");
const D = record(fixtures.secrets, A.imageId, "2026-12-20T10:30:00Z");
const cmpD = compareRecords(A, D);
test("an artifact with added files is labelled as a difference, not as no differences", () => {
    assert.equal(cmpD.files.addedCount, 3);
    assert.equal(diffLabel(cmpD), "Differences, none blocking");
    const files = cmpD.findings.find((f) => f.rule === "RBX-FILES-CHANGED");
    assert.ok(files, "expected an RBX-FILES-CHANGED finding");
    assert.equal(files.severity, "info");
    assert.match(files.title, /3 file\(s\) added/);
});
test("an environment row never says no archive differences about an artifact that has them", () => {
    // Regression: the environment row used the three-state verdict, so a deployed release with
    // added files rendered as "No archive differences" next to a diff view listing them.
    const records = new Map([
        [A.imageId, A],
        [D.imageId, D],
    ]);
    const envs = evaluateEnvironments([{ environment: "staging", imageId: D.imageId, at: "2026-12-20T10:35:00Z" }], records, ["staging"]);
    assert.equal(envs.length, 1);
    assert.equal(envs[0].archiveLabel, "Differences, none blocking");
    assert.notEqual(envs[0].archiveLabel, "No archive differences");
    assert.match(envs[0].remediation.detail, /no blocking finding in this deployment|inspected clear against baseline/);
});
test("an identical artifact is the only case called identical", () => {
    assert.equal(diffLabel(compareRecords(A, A)), "Identical artifact");
    const B = record(fixtures.b, A.imageId, "2026-12-20T09:50:00Z");
    assert.equal(diffLabel(compareRecords(A, B)), "Blocking archive difference");
});
test("the report page prints the difference label and still lists the added files", () => {
    const entries = [
        { label: "Release A", role: "approved baseline", record: A },
        { label: "Release D", role: "candidate", record: D, cmp: cmpD },
    ];
    const html = renderReport({
        service: "checkout-api",
        fixtureId: "fixture-set-1",
        generatedAt: "2026-12-20T10:35:00Z",
        entries,
        environments: evaluateEnvironments([], new Map([[A.imageId, A], [D.imageId, D]]), ["staging"]),
        deployments: [],
        limits: [],
        inventoryMethod: "built-in reader",
    });
    const dCard = html.slice(html.indexOf("Release D"), html.indexOf("Deployment ledger"));
    assert.match(dCard, /Differences, none blocking/);
    assert.doesNotMatch(dCard, /No archive differences/);
    assert.match(dCard, /\/app\/\.env\.production/);
    assert.match(dCard, /archive diff only/);
});
test("the dashboard row for the same artifact carries the same label", () => {
    const records = new Map([[A.imageId, A], [D.imageId, D]]);
    const bundle = { imageId: D.imageId, service: "checkout-api", generatedAt: "x", tools: {}, checks: [] };
    const rows = dashboardReleasesFrom({
        records,
        bundles: new Map([[D.imageId, bundle]]),
        vulnData: new Map(),
        secrets: new Map([[D.imageId, [{ findingId: "a", ruleId: "stripe-access-token", description: "", file: "app/.env.production", startLine: 4, endLine: 4, entropy: 4.7, tags: [] }]]]),
        secretsBlocking: false,
    });
    const dRow = rows.find((r) => r.imageId === D.imageId);
    assert.equal(dRow.archiveLabel, "Differences, none blocking");
    const html = renderDashboard({
        service: "checkout-api",
        generatedAt: "x",
        releases: rows,
        environments: [],
        deployments: [],
        tools: {},
        limits: [],
    });
    assert.match(html, /Differences, none blocking/);
    assert.doesNotMatch(html, /No archive differences/);
});
