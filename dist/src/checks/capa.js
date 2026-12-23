import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { runTool, tail, toolVersion, which } from "./run.js";
import { findingId, summarize } from "./refindings.js";
const DEFAULT_MAX_BINARIES = 5;
const DEFAULT_PER_BINARY_MS = 180_000;
/**
 * One hash over the whole rules tree: relative path plus bytes, sorted, so a verdict can be tied
 * to the exact rule set that produced it. Same idea as the YARA folder hash.
 */
export function rulesTreeHash(dir) {
    if (!existsSync(dir))
        return { files: 0, sha256: null };
    const entries = [];
    const walk = (d) => {
        for (const entry of readdirSync(d).sort()) {
            const p = join(d, entry);
            const st = statSync(p);
            if (st.isDirectory())
                walk(p);
            else if (entry.endsWith(".yml") || entry.endsWith(".yaml"))
                entries.push({ rel: relative(dir, p), path: p });
        }
    };
    walk(dir);
    entries.sort((a, b) => a.rel.localeCompare(b.rel));
    const h = createHash("sha256");
    for (const e of entries) {
        h.update(e.rel);
        h.update("\0");
        h.update(readFileSync(e.path));
        h.update("\0");
    }
    return { files: entries.length, sha256: entries.length ? h.digest("hex") : null };
}
function countRuleFiles(dir) {
    if (!existsSync(dir))
        return 0;
    let n = 0;
    for (const entry of readdirSync(dir)) {
        const p = join(dir, entry);
        const s = statSync(p);
        if (s.isDirectory())
            n += countRuleFiles(p);
        else if (entry.endsWith(".yml") || entry.endsWith(".yaml"))
            n += 1;
    }
    return n;
}
export function runCapa(opts) {
    const startedAt = new Date().toISOString();
    const t0 = Date.now();
    const tool = toolVersion("capa", ["--version"], opts.toolsDirs ?? []);
    const bin = which("capa", opts.toolsDirs ?? []);
    mkdirSync(opts.outDir, { recursive: true });
    const maxBinaries = opts.maxBinaries ?? DEFAULT_MAX_BINARIES;
    const perBinaryMs = opts.perBinaryMs ?? DEFAULT_PER_BINARY_MS;
    const rules = rulesTreeHash(opts.rulesDir);
    const ruleCount = rules.files;
    const rulesVersion = rules.sha256 ? `${rules.files} rule file(s) sha256:${rules.sha256.slice(0, 16)}` : null;
    const base = {
        id: "capa-capabilities",
        name: "Capability detection on flagged binaries (capa)",
        category: "inventory",
        status: "blocked",
        summary: "",
        tool: { name: "capa", version: tool.version, origin: "external" },
        startedAt,
        durationMs: 0,
        facts: {},
        evidence: [],
        inputs: opts.targets.length ? [{ path: join(opts.scanDir, opts.targets[0].file) }] : [],
        outputs: [],
        notes: [
            "Targeted on purpose: capa runs only on binaries another check already flagged, with a per-binary timeout.",
            "capa disassembles and matches rules; the binary is never executed.",
            "ATT&CK and MBC ids come from the rule's own metadata. A capability is a behaviour the code could perform, not proof that it does.",
            "A binary that was not analysed (timeout, cap reached, unreadable) is recorded as skipped with the reason, never counted as clean.",
        ],
    };
    if (!bin) {
        return {
            check: {
                ...base,
                summary: "capa is not installed here, so no binary was analysed. This is a blocked check, not a clean one.",
                durationMs: Date.now() - t0,
                facts: { untestedAgainstRealBinary: true },
                evidence: [{ kind: "blocked", detail: "capa not found on PATH or in the configured tool directory" }],
            },
            findings: [],
        };
    }
    if (ruleCount === 0) {
        return {
            check: {
                ...base,
                summary: `capa is installed but no rule files were found in ${opts.rulesDir}, so nothing was matched. This is a blocked check, not a clean one.`,
                durationMs: Date.now() - t0,
                facts: { untestedAgainstRealBinary: false },
                evidence: [{ kind: "blocked", detail: `no .yml rule files under ${opts.rulesDir}` }],
            },
            findings: [],
        };
    }
    const coverage = { attempted: 0, analysed: 0, skipped: [], failed: [] };
    const findings = [];
    const binaries = [];
    for (const target of opts.targets) {
        if (coverage.attempted >= maxBinaries) {
            coverage.skipped.push({ target: target.file, reason: `not analysed: cap of ${maxBinaries} binar(y|ies) per image reached` });
            continue;
        }
        const abs = join(opts.scanDir, target.file);
        if (!existsSync(abs)) {
            coverage.skipped.push({ target: target.file, reason: "flagged file is not present in the materialized filesystem" });
            continue;
        }
        coverage.attempted += 1;
        const started = Date.now();
        const outFile = join(opts.outDir, `${target.file.replace(/[^A-Za-z0-9._-]/g, "_")}.capa.json`);
        const run = runTool(bin, ["-q", "-j", "-r", opts.rulesDir, abs], { timeoutMs: perBinaryMs });
        const ms = Date.now() - started;
        if (run.timedOut) {
            coverage.skipped.push({ target: target.file, reason: `capa did not finish within ${Math.round(perBinaryMs / 1000)}s` });
            binaries.push({ file: target.file, reason: target.reason, rules: 0, attack: [], mbc: [], ms, state: "timed out" });
            continue;
        }
        let doc = {};
        const text = run.stdout ?? "";
        const jsonStart = text.indexOf("{");
        try {
            doc = JSON.parse(jsonStart >= 0 ? text.slice(jsonStart) : text);
        }
        catch {
            coverage.failed.push({ target: target.file, reason: `capa output was not JSON (exit ${run.code ?? "?"}): ${tail(run.stderr, 2) || "no stderr"}` });
            binaries.push({ file: target.file, reason: target.reason, rules: 0, attack: [], mbc: [], ms, state: "output not parsed" });
            continue;
        }
        writeFileSync(outFile, JSON.stringify(doc, null, 2) + "\n");
        coverage.analysed += 1;
        const sha = createHash("sha256").update(readFileSync(abs)).digest("hex");
        const attack = [];
        const mbc = [];
        let matched = 0;
        for (const [name, body] of Object.entries(doc.rules ?? {})) {
            matched += 1;
            const meta = body.meta ?? {};
            const attacks = (meta.attack ?? []).map((a) => a.id).filter((v) => Boolean(v));
            const mbcs = (meta.mbc ?? []).map((m) => m.id).filter((v) => Boolean(v));
            attack.push(...attacks);
            mbc.push(...mbcs);
            // capa 10 reports the first match as an address object; older builds report a bare number.
            const first = body.matches?.[0]?.[0];
            const addr = typeof first === "number"
                ? first
                : first && typeof first === "object" && "value" in first
                    ? Number(first.value)
                    : null;
            findings.push({
                id: findingId("capa-capabilities", name, target.file, addr),
                checkId: "capa-capabilities",
                ruleId: name,
                title: name,
                severity: attacks.length > 0 ? "medium" : "info",
                file: target.file,
                offset: null,
                address: addr === null || Number.isNaN(addr) ? null : `0x${addr.toString(16)}`,
                tool: "capa",
                toolVersion: doc.meta?.version ?? tool.version,
                rulesVersion,
                inputSha256: sha,
                attack: attacks,
                mbc: mbcs,
                detail: [
                    meta.namespace ? `namespace ${meta.namespace}` : "",
                    attacks.length ? `ATT&CK ${attacks.join(", ")}` : "",
                    mbcs.length ? `MBC ${mbcs.join(", ")}` : "",
                ]
                    .filter(Boolean)
                    .join("; "),
            });
        }
        binaries.push({
            file: target.file,
            reason: target.reason,
            rules: matched,
            attack: [...new Set(attack)],
            mbc: [...new Set(mbc)],
            ms,
            state: "analysed",
        });
    }
    const facts = summarize(findings);
    const attackIds = [...new Set(findings.flatMap((f) => (/ATT&CK ([^;]+)/.exec(f.detail)?.[1] ?? "").split(",").map((s) => s.trim()).filter(Boolean)))];
    const mbcIds = [...new Set(findings.flatMap((f) => (/MBC ([^;]+)/.exec(f.detail)?.[1] ?? "").split(",").map((s) => s.trim()).filter(Boolean)))];
    const status = coverage.attempted === 0
        ? coverage.skipped.length > 0
            ? "skipped"
            : "skipped"
        : coverage.failed.length > 0 && coverage.analysed === 0
            ? "error"
            : "pass";
    const summary = coverage.attempted === 0
        ? opts.targets.length === 0
            ? "no binary was flagged by the other checks, so capa had nothing to analyse."
            : "none of the flagged binaries could be analysed, so nothing was checked."
        : `capa ${tool.version ?? "?"} analysed ${coverage.analysed} of ${coverage.attempted} flagged binar(y|ies) and matched ${findings.length} rule(s)` +
            `${attackIds.length ? `; ATT&CK ${attackIds.join(", ")}` : ""}${mbcIds.length ? `; MBC ${mbcIds.length} id(s)` : ""}` +
            `${coverage.skipped.length ? `; ${coverage.skipped.length} not analysed` : ""}.`;
    return {
        check: {
            ...base,
            status,
            summary,
            durationMs: Date.now() - t0,
            facts: { ...facts, attack: attackIds, mbc: mbcIds, binaries, rulesDir: opts.rulesDir, ruleFiles: ruleCount, rulesVersion, rulesTreeSha256: rules.sha256, coverage },
            evidence: [
                { kind: "command", detail: `${bin} -q -j -r ${opts.rulesDir} <binary> (per binary, ${Math.round(perBinaryMs / 1000)}s cap)` },
                { kind: "rules", detail: rulesVersion ?? "no rule files found" },
                { kind: "coverage", detail: `attempted ${coverage.attempted}, analysed ${coverage.analysed}, skipped ${coverage.skipped.length}, failed ${coverage.failed.length}` },
                ...binaries.map((b) => ({ kind: "target", detail: `${b.file}: ${b.state}, ${b.rules} rule(s)${b.attack.length ? `, ATT&CK ${b.attack.join(", ")}` : ""} (${b.ms} ms) - picked because ${b.reason}` })),
                ...coverage.skipped.map((s) => ({ kind: "skipped", detail: `${s.target}: ${s.reason}` })),
            ],
            outputs: [{ path: opts.outDir }],
            coverage,
            notes: base.notes,
        },
        findings,
    };
}
/** Pick the binaries capa should look at: anything a static check already flagged, worst first. */
export function pickCapaTargets(scanDir, flagged, limit = DEFAULT_MAX_BINARIES) {
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const seen = new Map();
    for (const f of flagged) {
        const abs = join(scanDir, f.file);
        if (!existsSync(abs))
            continue;
        const current = seen.get(f.file);
        const r = rank[f.severity] ?? 9;
        if (!current || r < current.rank)
            seen.set(f.file, { file: f.file, reason: f.reason, rank: r });
    }
    return [...seen.values()]
        .sort((a, b) => a.rank - b.rank || a.file.localeCompare(b.file))
        .slice(0, limit)
        .map(({ file, reason }) => ({ file, reason }));
}
export function relativeTo(dir, path) {
    return path.startsWith(dir) ? relative(dir, path) : path.replace(/^\/+/, "");
}
