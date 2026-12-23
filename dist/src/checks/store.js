import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
export class CheckStore {
    dir;
    constructor(dir) {
        this.dir = dir;
        mkdirSync(dir, { recursive: true });
    }
    file(imageId) {
        return join(this.dir, `${imageId.replace(/^sha256:/, "")}.json`);
    }
    save(bundle) {
        writeFileSync(this.file(bundle.imageId), JSON.stringify(bundle, null, 2) + "\n", "utf8");
    }
    get(imageId) {
        const path = this.file(imageId);
        if (!existsSync(path))
            return undefined;
        return JSON.parse(readFileSync(path, "utf8"));
    }
    all() {
        const out = new Map();
        if (!existsSync(this.dir))
            return out;
        for (const name of readdirSync(this.dir).filter((n) => n.endsWith(".json")).sort()) {
            const bundle = JSON.parse(readFileSync(join(this.dir, name), "utf8"));
            out.set(bundle.imageId, bundle);
        }
        return out;
    }
}
export function vulnStore(dir) {
    mkdirSync(dir, { recursive: true });
    const file = (id) => join(dir, `${id.replace(/^sha256:/, "")}.vulns.json`);
    return {
        save(data) {
            writeFileSync(file(data.imageId), JSON.stringify(data, null, 2) + "\n", "utf8");
        },
        get(imageId) {
            const p = file(imageId);
            return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined;
        },
    };
}
const vkey = (m) => `${m.id}|${m.package}`;
export function diffVulnerabilities(base, cand) {
    if (!base) {
        return { baselineTotal: 0, candidateTotal: cand.length, introduced: [], resolved: [], persisting: [], baselineAvailable: false };
    }
    const b = new Map(base.map((m) => [vkey(m), m]));
    const c = new Map(cand.map((m) => [vkey(m), m]));
    const introduced = [...c.entries()].filter(([k]) => !b.has(k)).map(([, v]) => v);
    const resolved = [...b.entries()].filter(([k]) => !c.has(k)).map(([, v]) => v);
    const persisting = [...c.entries()].filter(([k]) => b.has(k)).map(([, v]) => v);
    return { baselineTotal: base.length, candidateTotal: cand.length, introduced, resolved, persisting, baselineAvailable: true };
}
/** Turn vulnerability and secret results into findings on the same scale as the diff rules. */
export function extraFindings(opts) {
    const out = [];
    const { diff } = opts;
    if (diff.introduced.length > 0) {
        out.push({
            rule: "RBX-VULN-NEW",
            severity: "advisory",
            title: `${diff.introduced.length} advisory match(es) not present in the approved baseline`,
            detail: diff.introduced
                .slice(0, 12)
                .map((m) => `${m.id} ${m.package}@${m.version} (${m.severity}${m.fixedIn.length ? `, fixed in ${m.fixedIn[0]}` : ", no fix published"})`)
                .join("; "),
            evidence: diff.introduced.slice(0, 12).map((m) => ({ kind: "match", detail: `${m.id} on ${m.package}@${m.version} (${m.matchType ?? "match"})` })),
        });
    }
    if (diff.resolved.length > 0) {
        out.push({
            rule: "RBX-VULN-FIXED",
            severity: "info",
            title: `${diff.resolved.length} baseline advisory match(es) no longer apply`,
            detail: diff.resolved.slice(0, 12).map((m) => `${m.id} ${m.package}@${m.version}`).join("; "),
            evidence: [{ kind: "match", detail: "these matches were in the baseline scan and are absent from the candidate scan" }],
        });
    }
    if (opts.secrets.length > 0) {
        out.push({
            rule: "RBX-SECRET-EXPOSED",
            severity: opts.secretsBlocking ? "blocking" : "advisory",
            title: `${opts.secrets.length} credential pattern match(es) inside the image files`,
            detail: `Files: ${[...new Set(opts.secrets.map((s) => s.file))].slice(0, 8).join(", ")}. Values were discarded; only rule, path and line are recorded. A match can be a placeholder or a false positive.`,
            evidence: opts.secrets.slice(0, 12).map((s) => ({ kind: "match", detail: `${s.ruleId} at ${s.file}:${s.startLine}` })),
        });
    }
    if (opts.dbAgeDays !== null && opts.dbAgeDays > 7) {
        out.push({
            rule: "RBX-VULN-DB-STALE",
            severity: "info",
            title: `vulnerability database is ${opts.dbAgeDays} day(s) old`,
            detail: "A scan against a stale database is not evidence that the artifact is clean.",
            evidence: [{ kind: "database", detail: `${opts.dbAgeDays} day(s) since the database was built` }],
        });
    }
    return out;
}
export function mergeFindings(base, extra) {
    const findings = [...base.findings, ...extra];
    const verdict = findings.some((f) => f.severity === "blocking")
        ? "blocking"
        : findings.some((f) => f.severity === "advisory")
            ? "attention"
            : "clean";
    return { ...base, findings, verdict, exitCode: verdict === "blocking" ? 2 : 0 };
}
export function summarizeChecks(checks) {
    const out = { pass: 0, fail: 0, blocked: 0, absent: 0, error: 0, skipped: 0 };
    for (const c of checks)
        out[c.status] = (out[c.status] ?? 0) + 1;
    return out;
}
