import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "../src/archive.js";
import { buildFixtures } from "../src/fixtures.js";
import { makeRecord } from "../src/model.js";
import { buildInventory } from "../src/inventory.js";
import { pairDiff, renderDiffPage } from "../src/diff.js";
const dir = mkdtempSync(join(tmpdir(), "rbx-compat-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
const docker = readImageArchive(fixtures.a, readFileSync(fixtures.a));
const oci = readImageArchive(fixtures.ociA, readFileSync(fixtures.ociA));
const multi = readImageArchive(fixtures.ociMulti, readFileSync(fixtures.ociMulti));
const compressed = readImageArchive(fixtures.compressedSave, readFileSync(fixtures.compressedSave));
function recordOf(path, baseline = null) {
    const archive = readImageArchive(path, readFileSync(path));
    return makeRecord(archive, { service: "checkout-api", fixtureId: "compat", archiveName: path, archiveSha256: "x", baselineImageId: baseline });
}
test("a multi-arch OCI index resolves to the linux/amd64 manifest", () => {
    assert.equal(multi.format, "oci-layout");
    assert.equal(multi.config.architecture, "amd64");
    assert.equal(multi.config.config?.User, "node");
    // The arm64 entry in the same index deliberately differs, so picking it would show up here.
    assert.notEqual(multi.imageId, "sha256:" + "0".repeat(64));
    assert.equal(multi.imageId, oci.imageId, "amd64 entry must be the same content as the single-arch layout");
});
test("a compressed docker-save archive reads to the same identity and files", () => {
    assert.equal(compressed.format, "docker-save");
    assert.equal(compressed.imageId, docker.imageId);
    assert.deepEqual([...compressed.files.keys()].sort(), [...docker.files.keys()].sort());
    assert.deepEqual(compressed.layerDiffIds, docker.layerDiffIds);
    const a = buildInventory(docker.files);
    const b = buildInventory(compressed.files);
    assert.deepEqual(b.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`), a.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`));
});
test("pairDiff reports every changed field and leaves unknown checks as not run", () => {
    const A = recordOf(fixtures.a);
    const B = recordOf(fixtures.b, A.imageId);
    const diff = pairDiff({ base: A, cand: B, labels: { base: "Release A", cand: "Release B" } });
    const byField = Object.fromEntries(diff.rows.map((r) => [r.field, r]));
    assert.equal(byField["Default runtime user"].changed, true);
    assert.match(byField["Default runtime user"].candidate, /root/);
    assert.equal(byField["Image ID"].changed, true);
    assert.equal(byField["Entrypoint"].changed, false);
    assert.equal(byField["SBOM packages (Syft)"].candidate, "not run");
    assert.equal(byField["Advisory matches"].candidate, "not scanned");
    assert.equal(byField["Credential matches"].candidate, "not scanned");
    assert.match(byField["Packages added"].candidate, /left-pad/);
    assert.ok(diff.changedCount >= 3);
    assert.equal(diff.archiveLabel, "Blocking archive difference");
});
test("the comparison page renders both sides and says differences are not a safety verdict", () => {
    const A = recordOf(fixtures.a);
    const C = recordOf(fixtures.c, A.imageId);
    const diff = pairDiff({ base: A, cand: C, labels: { base: "Release A (approved)", cand: "Release C (corrected)" } });
    const html = renderDiffPage({
        service: "checkout-api",
        generatedAt: "2026-12-22T00:00:00Z",
        diff,
        limits: ["a check that did not run is unknown"],
        top: [],
    });
    assert.match(html, /Release A \(approved\)/);
    assert.match(html, /Release C \(corrected\)/);
    assert.match(html, /field\(s\) differ/);
    assert.match(html, /not a judgement that either one is safe/);
    assert.match(html, /Default runtime user/);
});
