import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { CheckCoverage, CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";
import { findingId, normalizeSeverity, summarize, type FindingRecord } from "./refindings.js";

/**
 * blint: static analysis of the binaries inside the image. It reads ELF/PE/Mach-O headers,
 * hardening flags, imports and symbol versions, and reports findings per binary. It does not
 * execute anything.
 *
 * Output contract used here: `blint -i <dir> -o <out>` writes `findings.json`
 * (`{findings: [{id, title, description, severity, filename}]}`) and `analysis-coverage.json`
 * (`{units: {attempted, succeeded, failed, skipped}}`). Both files are read as data.
 */
export interface BlintRun {
  check: CheckResult;
  findings: FindingRecord[];
}

export function runBlint(opts: {
  scanDir: string;
  outDir: string;
  toolsDirs?: string[];
  timeoutMs?: number;
}): BlintRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  let tool = toolVersion("blint", ["--version"], opts.toolsDirs ?? []);
  const bin = which("blint", opts.toolsDirs ?? []);
  if (bin && !tool.version) {
    // blint has no version flag; the installed package metadata carries it.
    const pip = runTool("python3", ["-m", "pip", "show", "blint"], { timeoutMs: 30_000 });
    const m = /^Version:\s*(\S+)$/m.exec(pip.stdout ?? "");
    if (m?.[1]) tool = { ...tool, version: m[1] };
  }
  mkdirSync(opts.outDir, { recursive: true });

  const base: CheckResult = {
    id: "blint-binaries",
    name: "Binary hardening and hygiene (blint)",
    category: "inventory",
    status: "blocked",
    summary: "",
    tool: { name: "blint", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [{ path: opts.scanDir }],
    outputs: [],
    notes: [
      "blint reads binary headers and symbols; it does not run, unpack or emulate the binaries.",
      "Findings are per binary: this tool reports a file, not a byte offset, so offset is null on every finding from this check.",
      "A binary it could not analyse is recorded as skipped with the reason, and a run that analysed nothing is a skipped check, not a pass.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "blint is not installed here, so no binary was analysed. This is a blocked check, not a clean one.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: "blint not found on PATH or in the configured tool directory" }],
      },
      findings: [],
    };
  }

  const run = runTool(bin, ["-i", opts.scanDir, "-o", opts.outDir, "--no-banner", "-q"], { timeoutMs: opts.timeoutMs ?? 300_000 });
  const findingsPath = join(opts.outDir, "findings.json");
  const coveragePath = join(opts.outDir, "analysis-coverage.json");

  let coverage: CheckCoverage = { attempted: 0, analysed: 0, skipped: [], failed: [] };
  if (existsSync(coveragePath)) {
    try {
      const doc = JSON.parse(readFileSync(coveragePath, "utf8")) as {
        units?: { attempted?: number; succeeded?: number; failed?: number; skipped?: number };
        skipped?: { target?: string; reason?: string }[];
        failures?: { target?: string; reason?: string }[];
      };
      coverage = {
        attempted: doc.units?.attempted ?? 0,
        analysed: doc.units?.succeeded ?? 0,
        skipped: (doc.skipped ?? []).map((s) => ({ target: s.target ?? "", reason: s.reason ?? "" })),
        failed: (doc.failures ?? []).map((f) => ({ target: f.target ?? "", reason: f.reason ?? "" })),
      };
    } catch {
      /* coverage stays empty and is reported as unknown below */
    }
  }

  if (!existsSync(findingsPath)) {
    // blint writes findings.json only when it had at least one unit to analyse. No findings file
    // plus a coverage report saying "attempted 0" means there was no binary in this image: that is
    // a skipped check, not a pass and not a tool error.
    const nothingToAnalyse = !run.timedOut && coverage.attempted === 0;
    return {
      check: {
        ...base,
        status: run.timedOut ? "blocked" : nothingToAnalyse ? "skipped" : "error",
        summary: nothingToAnalyse
          ? "blint found no analysable binary in this image, so nothing was checked."
          : `blint produced no findings.json (exit ${run.code ?? "?"})${run.timedOut ? " after timing out" : ""}.`,
        durationMs: Date.now() - t0,
        coverage,
        evidence: [
          { kind: "command", detail: run.command.map((c) => (c === opts.scanDir ? "<scan dir>" : c)).join(" ") },
          { kind: "coverage", detail: `attempted ${coverage.attempted}, analysed ${coverage.analysed}, skipped ${coverage.skipped.length}, failed ${coverage.failed.length}` },
          { kind: "stderr", detail: tail(run.stderr, 8) || "(empty)" },
        ],
        outputs: existsSync(coveragePath) ? [{ path: coveragePath }] : [],
      },
      findings: [],
    };
  }

  let raw: { findings?: { id?: string; title?: string; description?: string; severity?: string; filename?: string }[] } = {};
  try {
    raw = JSON.parse(readFileSync(findingsPath, "utf8"));
  } catch {
    raw = {};
  }
  const findings: FindingRecord[] = (raw.findings ?? [])
    .filter((f) => f.id && f.filename)
    .map((f) => {
      const file = f.filename!.startsWith(opts.scanDir) ? relative(opts.scanDir, f.filename!) : f.filename!.replace(/^\/+/, "");
      const onDisk = join(opts.scanDir, file);
      const sha = existsSync(onDisk) ? createHash("sha256").update(readFileSync(onDisk)).digest("hex") : null;
      return {
        id: findingId("blint-binaries", f.id!, file, null),
        checkId: "blint-binaries",
        ruleId: f.id!,
        title: f.title ?? f.id!,
        severity: normalizeSeverity(f.severity),
        file,
        offset: null,
        address: null,
        tool: "blint",
        toolVersion: tool.version,
        rulesVersion: tool.version,
        inputSha256: sha,
        detail: (f.description ?? "").slice(0, 400),
      };
    });

  const facts = summarize(findings);
  const analysed = coverage.analysed;
  const status: CheckResult["status"] =
    coverage.attempted === 0 && findings.length === 0 ? "skipped" : coverage.failed.length > 0 ? "error" : "pass";

  const check: CheckResult = {
    ...base,
    status,
    summary:
      status === "skipped"
        ? "blint found no analysable binary in this image, so nothing was checked."
        : `blint ${tool.version ?? "?"} analysed ${analysed} of ${coverage.attempted} unit(s) and reported ${findings.length} finding(s)${coverage.failed.length ? `; ${coverage.failed.length} unit(s) failed to analyse` : ""}.`,
    durationMs: Date.now() - t0,
    facts: { ...facts, coverage },
    evidence: [
      { kind: "command", detail: run.command.map((c) => (c === opts.scanDir ? "<scan dir>" : c)).join(" ") },
      { kind: "coverage", detail: `attempted ${coverage.attempted}, analysed ${coverage.analysed}, skipped ${coverage.skipped.length}, failed ${coverage.failed.length}` },
      ...findings.slice(0, 10).map((f) => ({ kind: "finding", detail: `${f.ruleId} [${f.severity}] ${f.file}` })),
    ],
    outputs: [{ path: findingsPath }, { path: coveragePath }],
    coverage,
    notes: base.notes,
  };
  return { check, findings };
}
