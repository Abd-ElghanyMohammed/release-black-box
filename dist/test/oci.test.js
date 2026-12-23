import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "../src/archive.js";
import { buildFixtures } from "../src/fixtures.js";
import { buildInventory } from "../src/inventory.js";
const dir = mkdtempSync(join(tmpdir(), "rbx-oci-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
const docker = readImageArchive(fixtures.a, readFileSync(fixtures.a));
const oci = readImageArchive(fixtures.ociA, readFileSync(fixtures.ociA));
test("OCI layout archive is recognized as its own format", () => {
    assert.equal(oci.format, "oci-layout");
    assert.equal(docker.format, "docker-save");
    assert.equal(oci.repoRef, "fixture/checkout-api-a:latest");
});
test("the same image content yields the same identity from both archive formats", () => {
    assert.equal(oci.imageId, docker.imageId);
    assert.match(oci.imageId, /^sha256:[0-9a-f]{64}$/);
    assert.equal(oci.configDigest, oci.imageId);
});
test("both readers see the same filesystem, layers and config facts", () => {
    assert.deepEqual([...oci.files.keys()].sort(), [...docker.files.keys()].sort());
    assert.equal(oci.layerCount, docker.layerCount);
    assert.deepEqual(oci.layerDiffIds, docker.layerDiffIds);
    assert.equal(oci.config.config?.User, "node");
    assert.equal(oci.config.config?.User, docker.config.config?.User);
    assert.equal(oci.layerCreatedBy.length, docker.layerCreatedBy.length);
});
test("the built-in inventory is identical whichever archive format it reads", () => {
    const a = buildInventory(docker.files);
    const b = buildInventory(oci.files);
    assert.deepEqual(b.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`), a.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`));
    assert.equal(b.packages.length, 7);
});
test("an archive that is neither docker-save nor an OCI layout is refused", () => {
    assert.throws(() => readImageArchive("nonsense.tar", Buffer.alloc(1024)), /unrecognized image archive/);
});
