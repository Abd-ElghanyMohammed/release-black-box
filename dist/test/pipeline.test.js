import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runPipeline } from "../src/pipeline.js";
import { which } from "../src/checks/run.js";
const TOOLS = process.env.RBX_TOOLS ? [process.env.RBX_TOOLS] : [];
const haveAll = ["syft", "grype", "conftest", "gitleaks"].every((t) => which(t, TOOLS) !== null);
// The synthetic values planted in the secrets fixture. None of them may appear in any
// stored result, in any directory the pipeline writes.
const PLANTED = ["sk_live_4eC39HqLyjWDarjtT1zdp7dc", "ghp_16C7e42F292c6912E7710c838347Ae178B4a", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"];
function walk(dir) {
    const out = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory())
            out.push(...walk(path));
        else
            out.push(path);
    }
    return out;
}
test("end-to-end pipeline over synthetic images", { skip: !haveAll, timeout: 300_000 }, () => {
    const out = mkdtempSync(join(tmpdir(), "rbx-pipeline-"));
    const result = runPipeline({ outDir: out, toolsDirs: TOOLS, policiesDir: join(process.cwd(), "policies"), vulnThreshold: "none", secretsBlocking: false });
    const byLabel = Object.fromEntries(result.releases.map((r) => [r.label, r]));
    assert.equal(byLabel["Release A"].gate.decision, "allow");
    assert.equal(byLabel["Release B"].gate.decision, "block");
    assert.ok(byLabel["Release B"].denies.some((d) => d.includes("RBX-POLICY-ROOT")), byLabel["Release B"].denies.join(" | "));
    assert.equal(byLabel["Release C"].gate.decision, "allow");
    assert.equal(byLabel["Release D"].gate.decision, "review");
    assert.ok(byLabel["Release D"].secrets.length >= 2);
    // Every check either produced a result or says why it could not.
    for (const release of result.releases) {
        for (const check of release.bundle.checks) {
            assert.ok(["pass", "fail", "blocked", "error", "absent"].includes(check.status));
            assert.ok(check.summary.length > 0, `${check.id} has no summary`);
            assert.ok(check.tool.name.length > 0);
        }
        assert.equal(release.bundle.checks.length, 5);
    }
    // The verifier rejected the two negative controls, so a pass means something.
    for (const control of result.provenanceControls)
        assert.equal(control.status, "pass", `${control.name}: ${control.observed}`);
    // No planted credential survives anywhere in the pipeline output.
    const files = walk(out).filter((f) => !f.includes("/fixtures/"));
    const leaks = files.filter((f) => {
        const text = readFileSync(f, "latin1");
        return PLANTED.some((p) => text.includes(p));
    });
    assert.deepEqual(leaks, [], `planted credentials found in: ${leaks.join(", ")}`);
    assert.ok(existsSync(result.files.dashboard));
    const dashboard = readFileSync(result.files.dashboard, "utf8");
    assert.match(dashboard, /Release D/);
    assert.match(dashboard, /value discarded/);
    assert.ok(existsSync(result.files.pipeline));
});
