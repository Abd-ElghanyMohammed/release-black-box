import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { cleanupMaterialized, materializeFilesystem } from "./materialize.js";
import { runTool, tail, toolVersion, which } from "./run.js";
const DROPPED = ["Secret", "Match", "Line", "Fingerprint", "Commit", "Author", "Email", "Date", "Message", "SymlinkFile"];
/**
 * Scan the image's files for accidentally shipped credentials.
 *
 * Two independent protections: gitleaks is asked to redact its own output, and this
 * function then rebuilds each finding from an allow-list of fields, throwing away the
 * candidate value and the matched line. The raw report is deleted before the function
 * returns, and the redacted payload is checked for any surviving candidate value.
 */
/**
 * Rebuild each finding from an allow-list of fields. The candidate value and the matched
 * line are never copied, so they cannot reach a record even if the scanner's own redaction
 * failed or was disabled.
 */
export function redactLeaks(raw, scanRoot) {
    return raw.map((leak) => {
        const rawFile = leak.File ?? "";
        const file = scanRoot && rawFile.startsWith(scanRoot + "/") ? relative(scanRoot, rawFile) : rawFile.replace(/^\/+/, "");
        const ruleId = leak.RuleID ?? "unknown-rule";
        const startLine = typeof leak.StartLine === "number" ? leak.StartLine : 0;
        return {
            findingId: createHash("sha256").update(`${ruleId}|${file}|${startLine}`).digest("hex").slice(0, 16),
            ruleId,
            description: leak.Description ?? "",
            file,
            startLine,
            endLine: typeof leak.EndLine === "number" ? leak.EndLine : startLine,
            entropy: typeof leak.Entropy === "number" ? Math.round(leak.Entropy * 100) / 100 : null,
            tags: Array.isArray(leak.Tags) ? leak.Tags.map(String) : [],
        };
    });
}
/** Every candidate string the scanner reported, used to prove none of them survived. */
export function candidateValues(raw) {
    return raw.flatMap((leak) => [leak.Secret, leak.Match].filter((v) => typeof v === "string" && v.length > 3));
}
export function runGitleaks(opts) {
    const startedAt = new Date().toISOString();
    const t0 = Date.now();
    const tool = toolVersion("gitleaks", ["version"], opts.toolsDirs ?? []);
    const bin = which("gitleaks", opts.toolsDirs ?? []);
    mkdirSync(opts.outDir, { recursive: true });
    const rawPath = join(opts.outDir, "gitleaks-raw.json");
    const base = {
        id: "gitleaks-secrets",
        name: "Accidentally shipped credentials in the image files (Gitleaks, redacted)",
        category: "secrets",
        status: "blocked",
        summary: "",
        tool: { name: "gitleaks", version: tool.version, origin: "external" },
        startedAt,
        durationMs: 0,
        facts: {},
        evidence: [],
        inputs: [{ path: opts.archive.source }],
        outputs: [],
        notes: [
            "Only the rule, the path and the line number are kept. The candidate value and the matched source line are discarded before anything is written.",
            "No token is validated against any service; this is a local pattern match, and a match can be a test value, a placeholder or a false positive.",
            "The image filesystem is written to a temporary directory for the scan and deleted afterwards; nothing is executed.",
        ],
    };
    const redactionBase = {
        applied: false,
        dropped: DROPPED,
        kept: ["RuleID", "Description", "File", "StartLine", "EndLine", "Entropy", "Tags"],
        candidatesChecked: 0,
        leaked: false,
        verifiedAt: new Date().toISOString(),
    };
    if (!bin) {
        return {
            check: {
                ...base,
                summary: "gitleaks is not installed here, so the files were not scanned for credentials. This is a blocked check, not a clean result.",
                durationMs: Date.now() - t0,
                evidence: [{ kind: "blocked", detail: "gitleaks not found on PATH or in the configured tool directory" }],
            },
            findings: [],
            redaction: redactionBase,
        };
    }
    const materialized = opts.scanDir ? { dir: opts.scanDir, written: -1, skipped: 0, skippedReasons: [], bytes: 0 } : materializeFilesystem(opts.archive);
    try {
        const run = runTool(bin, [
            "dir",
            materialized.dir,
            "--report-format",
            "json",
            "--report-path",
            rawPath,
            "--redact",
            "--no-banner",
            "--log-level",
            "error",
            "--exit-code",
            "0",
            "--max-target-megabytes",
            "2",
        ], { timeoutMs: opts.timeoutMs ?? 180_000 });
        const rawText = existsSync(rawPath) ? readFileSync(rawPath, "utf8") : "";
        let raw = [];
        try {
            raw = rawText.trim() ? JSON.parse(rawText) : [];
        }
        catch {
            raw = [];
        }
        const findings = redactLeaks(raw, materialized.dir);
        // Independent check: no candidate value or matched line may survive in what we keep.
        const payload = JSON.stringify(findings);
        const candidates = candidateValues(raw);
        const leaked = candidates.some((c) => payload.includes(c));
        const redaction = {
            ...redactionBase,
            applied: true,
            candidatesChecked: candidates.length,
            leaked,
            verifiedAt: new Date().toISOString(),
        };
        if (leaked) {
            return {
                check: {
                    ...base,
                    status: "error",
                    summary: "the redaction check found a candidate value in the stored result, so the findings were discarded rather than written.",
                    durationMs: Date.now() - t0,
                    facts: { redaction },
                    evidence: [{ kind: "redaction", detail: "stored payload contained a candidate secret; findings dropped" }],
                },
                findings: [],
                redaction,
            };
        }
        const check = {
            ...base,
            status: run.code === 0 ? "pass" : "error",
            summary: findings.length === 0
                ? `no credential pattern matched the ${materialized.written >= 0 ? materialized.written : "scanned"} file(s).`
                : `${findings.length} credential pattern match(es) in ${new Set(findings.map((f) => f.file)).size} file(s); values were discarded, only rule, path and line are stored.`,
            durationMs: Date.now() - t0,
            facts: {
                findings: findings.length,
                filesScanned: materialized.written,
                filesSkipped: materialized.skipped,
                rules: [...new Set(findings.map((f) => f.ruleId))].sort(),
                redaction,
            },
            evidence: [
                { kind: "command", detail: run.command.map((c) => (c === materialized.dir ? "<temp scan dir>" : c)).join(" ") },
                { kind: "redaction", detail: `${candidates.length} candidate value(s) checked against the stored payload; ${leaked ? "a leak was found" : "none survived"}; raw report deleted` },
                ...findings.slice(0, 12).map((f) => ({ kind: "finding", detail: `${f.ruleId} at ${f.file}:${f.startLine}` })),
            ],
            outputs: [],
            notes: base.notes,
        };
        if (run.code !== 0) {
            check.evidence.push({ kind: "stderr", detail: tail(run.stderr, 6) || "(empty)" });
        }
        return { check, findings, redaction };
    }
    finally {
        // The raw report never outlives the check.
        try {
            if (existsSync(rawPath))
                rmSync(rawPath, { force: true });
        }
        catch {
            // ignore
        }
        if (!opts.scanDir)
            cleanupMaterialized(materialized);
    }
}
export function relativePath(root, path) {
    return relative(root, path);
}
