import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "../src/archive.js";
import { buildFixtures } from "../src/fixtures.js";
import { makeRecord } from "../src/model.js";
import { candidateValues, redactLeaks, runGitleaks } from "../src/checks/gitleaks.js";
import { generateTestKeyPair, signStatement, syntheticStatement, verifyProvenance, writeBundle } from "../src/checks/provenance.js";
import { parseDeploymentManifest } from "../src/deployconfig.js";
import { buildPolicyInput } from "../src/policyinput.js";
import { runConftest } from "../src/checks/conftest.js";
import { which } from "../src/checks/run.js";
const dir = mkdtempSync(join(tmpdir(), "rbx-checks-"));
const fixtures = buildFixtures(join(dir, "fixtures"));
const TOOLS = process.env.RBX_TOOLS ? [process.env.RBX_TOOLS] : [];
function recordOf(path) {
    const raw = readFileSync(path);
    const archive = readImageArchive(path, raw);
    return { archive, record: makeRecord(archive, { service: "checkout-api", fixtureId: "t", archiveName: path, archiveSha256: "x", baselineImageId: null }) };
}
const A = recordOf(fixtures.a);
const B = recordOf(fixtures.b);
const D = recordOf(fixtures.secrets);
// --- credential redaction -------------------------------------------------
const RAW_LEAKS = [
    {
        RuleID: "stripe-access-token",
        Description: "Stripe key",
        File: "/tmp/rbx-scan-abc/app/.env",
        StartLine: 4,
        EndLine: 4,
        Entropy: 4.75,
        Secret: "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        Match: "STRIPE_SECRET_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        Fingerprint: "abc:app/.env:stripe-access-token:4",
        Author: "someone",
        Email: "someone@example.com",
        Commit: "deadbeef",
        Message: "add env",
        Date: "2026-12-01T00:00:00Z",
        Tags: [],
    },
];
test("redaction keeps only rule, relative path and line", () => {
    const findings = redactLeaks(RAW_LEAKS, "/tmp/rbx-scan-abc");
    assert.equal(findings.length, 1);
    assert.equal(findings[0].file, "app/.env");
    assert.equal(findings[0].startLine, 4);
    assert.equal(findings[0].ruleId, "stripe-access-token");
    const payload = JSON.stringify(findings);
    for (const candidate of candidateValues(RAW_LEAKS)) {
        assert.ok(!payload.includes(candidate), "a candidate value survived redaction");
    }
    for (const field of ["Secret", "Match", "Fingerprint", "Author", "Email", "Commit", "Message"]) {
        assert.ok(!payload.includes(field), `dropped field ${field} is still present`);
    }
});
test("redaction also strips the temp scan root from absolute scanner paths", () => {
    const findings = redactLeaks(RAW_LEAKS, "/tmp/rbx-scan-abc");
    assert.ok(!findings[0].file.includes("rbx-scan"));
});
// --- provenance -----------------------------------------------------------
const keys = generateTestKeyPair();
const bundleDir = join(dir, "prov");
test("a signature made for this artifact verifies, and the subject digest matches", () => {
    const path = join(bundleDir, "a.dsse.json");
    writeBundle(path, signStatement({ statement: syntheticStatement({ imageId: A.record.imageId, service: "checkout-api", revision: "r1" }), privateKeyPem: keys.privateKeyPem, keyid: keys.keyid }));
    const pub = join(bundleDir, "pub.pem");
    writeFileSync(pub, keys.publicKeyPem);
    const run = verifyProvenance({ imageId: A.record.imageId, bundlePath: path, publicKeyPath: pub });
    assert.equal(run.check.status, "pass");
    assert.equal(run.subjectMatches, true);
    assert.equal(run.signatureValid, true);
});
test("the same bundle fails against a different artifact", () => {
    const path = join(bundleDir, "a.dsse.json");
    const pub = join(bundleDir, "pub.pem");
    const run = verifyProvenance({ imageId: B.record.imageId, bundlePath: path, publicKeyPath: pub });
    assert.equal(run.check.status, "fail");
    assert.equal(run.subjectMatches, false);
    assert.match(run.check.summary, /is not this artifact/);
});
test("editing the payload after signing breaks the signature", () => {
    const path = join(bundleDir, "a.dsse.json");
    const pub = join(bundleDir, "pub.pem");
    const envelope = JSON.parse(readFileSync(path, "utf8"));
    const statement = JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
    statement.subject = [{ name: "checkout-api", digest: { sha256: B.record.imageId.replace(/^sha256:/, "") } }];
    const tampered = join(bundleDir, "tampered.dsse.json");
    writeFileSync(tampered, JSON.stringify({ ...envelope, payload: Buffer.from(JSON.stringify(statement)).toString("base64") }));
    const run = verifyProvenance({ imageId: B.record.imageId, bundlePath: tampered, publicKeyPath: pub });
    assert.equal(run.signatureValid, false);
    assert.equal(run.check.status, "fail");
});
test("no bundle means not run, never a pass", () => {
    const run = verifyProvenance({ imageId: A.record.imageId, bundlePath: null, publicKeyPath: null });
    assert.equal(run.check.status, "absent");
    assert.match(run.check.summary, /not a pass/);
});
// --- deployment manifest intent -------------------------------------------
test("a manifest asking for a non-root identity is read as an override", () => {
    const intent = parseDeploymentManifest(readFileSync(fixtures.manifestOverride, "utf8"), "staging.yaml");
    assert.equal(intent.overrideVerified, true);
    assert.equal(intent.runAsUser, 10001);
    assert.equal(intent.runAsNonRoot, true);
    assert.equal(intent.containers.length, 1);
    assert.equal(intent.containers[0].runAsUser, 10001);
});
test("a manifest without a security context is read as no override", () => {
    const intent = parseDeploymentManifest(readFileSync(fixtures.manifestNoOverride, "utf8"), "staging.yaml");
    assert.equal(intent.overrideVerified, false);
    assert.equal(intent.runAsUser, null);
    assert.ok(intent.notes.some((n) => n.includes("image config default applies")));
});
test("the policy document records the override as intent, not enforcement", () => {
    const intent = parseDeploymentManifest(readFileSync(fixtures.manifestOverride, "utf8"), "staging.yaml");
    const input = buildPolicyInput({
        record: B.record,
        bundle: undefined,
        comparison: undefined,
        vulnDiff: undefined,
        vulns: { total: 0, critical: 0, high: 0, dbBuilt: null, dbAgeDays: null },
        secrets: [],
        deployment: { environment: "staging", imageId: B.record.imageId, intent },
        sbomComponents: null,
    });
    assert.equal(input.release.user.is_root, true);
    assert.equal(input.deployment.override_verified, true);
    assert.equal(input.deployment.points_at_release, true);
});
// --- secrets end to end (needs the gitleaks binary) -----------------------
test("the secrets fixture is caught by gitleaks and stored without values", { skip: which("gitleaks", TOOLS) === null }, () => {
    const out = join(dir, "secrets-out");
    const run = runGitleaks({ archive: D.archive, outDir: out, toolsDirs: TOOLS });
    assert.equal(run.check.status, "pass");
    assert.ok(run.findings.length >= 2, `expected at least two findings, got ${run.findings.length}`);
    assert.equal(run.redaction.applied, true);
    assert.equal(run.redaction.leaked, false);
    assert.ok(run.redaction.candidatesChecked > 0);
    assert.equal(existsSync(join(out, "gitleaks-raw.json")), false, "the raw scanner report must not survive the check");
});
test("the approved baseline has no credential patterns", { skip: which("gitleaks", TOOLS) === null }, () => {
    const run = runGitleaks({ archive: A.archive, outDir: join(dir, "secrets-a"), toolsDirs: TOOLS });
    assert.equal(run.findings.length, 0);
    assert.equal(run.check.status, "pass");
});
// --- release rules (needs the conftest binary) ----------------------------
test("the Rego rules deny a root image with no override and allow a non-root one", { skip: which("conftest", TOOLS) === null }, () => {
    const policyDir = join(process.cwd(), "policies");
    const rootInput = buildPolicyInput({
        record: B.record,
        bundle: undefined,
        comparison: undefined,
        vulnDiff: undefined,
        vulns: { total: 0, critical: 0, high: 0, dbBuilt: null, dbAgeDays: null },
        secrets: [],
        sbomComponents: 7,
    });
    const p1 = join(dir, "policy-b.json");
    writeFileSync(p1, JSON.stringify(rootInput));
    const denied = runConftest({ inputPath: p1, policyDir, outDir: join(dir, "conf-b"), toolsDirs: TOOLS });
    assert.ok(denied.denies.some((d) => d.includes("RBX-POLICY-ROOT")), denied.denies.join(" | "));
    const safeInput = buildPolicyInput({
        record: A.record,
        bundle: undefined,
        comparison: undefined,
        vulnDiff: undefined,
        vulns: { total: 0, critical: 0, high: 0, dbBuilt: null, dbAgeDays: null },
        secrets: [],
        sbomComponents: 7,
    });
    const p2 = join(dir, "policy-a.json");
    writeFileSync(p2, JSON.stringify(safeInput));
    const passed = runConftest({ inputPath: p2, policyDir, outDir: join(dir, "conf-a"), toolsDirs: TOOLS });
    assert.ok(!passed.denies.some((d) => d.includes("RBX-POLICY-ROOT")), passed.denies.join(" | "));
});
