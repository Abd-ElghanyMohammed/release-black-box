import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { CheckCoverage, CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";
import { findingId, summarize, type FindingRecord } from "./refindings.js";

/**
 * unblob: recursive extraction of archives and containers found inside the image's files, so the
 * scanners see what was inside them and not only the outer file. It identifies formats by magic
 * and hands each chunk to a handler; nothing here runs anything the archive contains.
 *
 * Output contract used here: `unblob <dir> -e <extract dir> --report <report.json>` writes a JSON
 * list of tasks, each with `reports[]` entries typed by `__typename__`:
 *   ChunkReport          {handler_name, start_offset, end_offset, size, is_encrypted}
 *   UnknownChunkReport   {start_offset, end_offset, size, randomness: {shannon: {mean, percentages}}}
 *   MultiFileReport      {handler_name, name, paths}
 *   ExtractorDependencyNotFoundReport {dependencies}   <- a handler that could not run
 * A chunk nothing could identify is not discarded: its measured randomness becomes a policy fact.
 */
export interface UnblobRun {
  check: CheckResult;
  findings: FindingRecord[];
  /** Where the extracted tree lives, so the other scanners can be pointed at it too. */
  extractDir: string;
}

interface Report {
  __typename__?: string;
  [key: string]: unknown;
}

interface Task {
  task?: { path?: string; depth?: number };
  reports?: Report[];
  subtasks?: Task[];
}

/** unblob reports Shannon randomness either as 0-8 bits or as 0-100 percent; normalise to bits. */
function entropyBits(mean: number | undefined): number | null {
  if (typeof mean !== "number" || Number.isNaN(mean)) return null;
  return mean > 8 ? (mean / 100) * 8 : mean;
}

const HIGH_ENTROPY_BITS = 7.2;

function walkTasks(tasks: Task[], out: { path: string; depth: number; reports: Report[] }[]): void {
  for (const t of tasks) {
    out.push({ path: String(t.task?.path ?? ""), depth: Number(t.task?.depth ?? 0), reports: t.reports ?? [] });
    if (t.subtasks?.length) walkTasks(t.subtasks, out);
  }
}

/** Shannon entropy in bits per byte over the whole buffer. 8.0 is the maximum. */
export function shannonEntropy(bytes: Buffer): number {
  if (bytes.length === 0) return 0;
  const counts = new Array<number>(256).fill(0);
  for (const b of bytes) counts[b] = (counts[b] ?? 0) + 1;
  let bits = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / bytes.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

function countFiles(dir: string): number {
  let n = 0;
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    const s = statSync(p);
    if (s.isDirectory()) n += countFiles(p);
    else if (s.isFile()) n += 1;
  }
  return n;
}

export function runUnblob(opts: {
  scanDir: string;
  outDir: string;
  toolsDirs?: string[];
  /** Per-file wall clock; a file that exceeds it is recorded as failed with the reason. */
  perFileMs?: number;
  maxFiles?: number;
  /** Files smaller than this are not handed to unblob; they are counted and reported. */
  minFileBytes?: number;
}): UnblobRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("unblob", ["--version"], opts.toolsDirs ?? []);
  const bin = which("unblob", opts.toolsDirs ?? []);
  const extractDir = join(opts.outDir, "extracted");
  // unblob refuses to extract into a directory that already exists, so only the parent is created.
  mkdirSync(opts.outDir, { recursive: true });

  const base: CheckResult = {
    id: "unblob-unpack",
    name: "Nested archive extraction (unblob)",
    category: "inventory",
    status: "blocked",
    summary: "",
    tool: { name: "unblob", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [{ path: opts.scanDir }],
    outputs: [],
    notes: [
      "Archives inside the image are unpacked into a staging directory so the other checks can see their contents.",
      "Nothing extracted is executed or installed; extracted files are read as bytes, exactly like the image's own files.",
      "A container no handler could identify is kept as a fact with its measured entropy; high entropy is a reason to look, not a verdict.",
      "A handler whose dependency is missing is recorded as skipped with the missing dependency named, never as a clean result.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "unblob is not installed here, so nothing was unpacked. This is a blocked check, not a clean one.",
        durationMs: Date.now() - t0,
        facts: { untestedAgainstRealBinary: true },
        evidence: [{ kind: "blocked", detail: "unblob not found on PATH or in the configured tool directory" }],
      },
      findings: [],
      extractDir,
    };
  }

  // unblob takes one file per invocation, so each file in the image is handed to it in turn. A
  // file that fails to process is recorded as failed with unblob's own message.
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir).sort()) {
      const p = join(dir, entry);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.isFile()) files.push(p);
    }
  };
  walk(opts.scanDir);
  const maxFiles = opts.maxFiles ?? 200;
  // unblob starts a fresh process per file, so a whole rootfs is thousands of them. Files below
  // the floor are skipped and counted, with the floor stated as a limit - never silently ignored.
  const floor = opts.minFileBytes ?? 256;
  const aboveFloor = files.filter((f) => {
    try {
      return statSync(f).size >= floor;
    } catch {
      return false;
    }
  });
  const selected = aboveFloor.slice(0, maxFiles);
  const belowFloor = files.length - aboveFloor.length;
  const reports: { file: string; path: string }[] = [];
  const failed: { target: string; reason: string }[] = [];
  let analysed = 0;
  for (const file of selected) {
    const rel = relative(opts.scanDir, file);
    const safe = rel.replace(/[^A-Za-z0-9._-]/g, "_");
    const reportPath = join(opts.outDir, `${safe}.report.json`);
    const run = runTool(bin, [file, "-e", join(extractDir, safe), "--report", reportPath], { timeoutMs: opts.perFileMs ?? 60_000 });
    if (!existsSync(reportPath)) {
      failed.push({ target: rel, reason: run.timedOut ? `unblob did not finish within ${Math.round((opts.perFileMs ?? 60_000) / 1000)}s` : tail(run.stderr, 3) || `unblob exited ${run.code}` });
      continue;
    }
    analysed += 1;
    reports.push({ file: rel, path: reportPath });
  }

  const flat: { path: string; depth: number; reports: Report[]; input: string }[] = [];
  for (const r of reports) {
    let tasks: Task[] = [];
    try {
      tasks = JSON.parse(readFileSync(r.path, "utf8")) as Task[];
    } catch {
      tasks = [];
    }
    const inner: { path: string; depth: number; reports: Report[] }[] = [];
    walkTasks(tasks, inner);
    for (const t of inner) flat.push({ ...t, input: r.file });
  }

  const findings: FindingRecord[] = [];
  const handlers = new Set<string>();
  const missingDeps = new Set<string>();
  const identified = new Set<string>();
  let archives = 0;
  let unknownChunks = 0;
  let highEntropyChunks = 0;
  let maxEntropy: number | null = null;
  let extractedFiles = 0;

  for (const entry of flat) {
    // Depth 0 is the image file itself; deeper entries live in the extraction directory, so the
    // finding points at the container the team can actually go and look at.
    const isRoot = entry.depth === 0;
    const container = isRoot ? entry.input : entry.path.replace(/^.*_extract\//, "");
    const containerSha = isRoot && existsSync(entry.path) ? createHash("sha256").update(readFileSync(entry.path)).digest("hex") : null;

    for (const report of entry.reports) {
      const kind = String(report.__typename__ ?? "");
      if (kind === "ChunkReport" || kind === "MultiFileReport") {
        archives += 1;
        if (entry.depth === 0) identified.add(entry.input);
        const handler = String(report.handler_name ?? "unknown").toLowerCase();
        handlers.add(handler);
        const start = typeof report.start_offset === "number" ? report.start_offset : null;
        const encrypted = report.is_encrypted === true;
        const paths = Array.isArray(report.paths) ? (report.paths as unknown[]).length : 0;
        extractedFiles += paths;
        findings.push({
          id: findingId("unblob-unpack", handler, container || entry.path, start),
          checkId: "unblob-unpack",
          ruleId: handler,
          title: `container handled by ${handler}${encrypted ? " (encrypted)" : ""}`,
          severity: encrypted ? "medium" : "info",
          file: container || entry.path,
          offset: start,
          address: null,
          tool: "unblob",
          toolVersion: tool.version,
          rulesVersion: null,
          inputSha256: containerSha,
          detail: `${kind === "MultiFileReport" ? "multi-file container" : "chunk"} at offset ${start ?? "?"}, ${String(report.size ?? "?")} byte(s), handler ${handler}${paths ? `, ${paths} extracted path(s)` : ""}${encrypted ? ", marked encrypted" : ""}`,
        });
      } else if (kind === "UnknownChunkReport") {
        unknownChunks += 1;
        const randomness = report.randomness as { shannon?: { mean?: number } } | undefined;
        const bits = entropyBits(randomness?.shannon?.mean);
        if (bits !== null) maxEntropy = maxEntropy === null ? bits : Math.max(maxEntropy, bits);
        const start = typeof report.start_offset === "number" ? report.start_offset : null;
        if (bits !== null && bits >= HIGH_ENTROPY_BITS) {
          highEntropyChunks += 1;
          findings.push({
            id: findingId("unblob-unpack", "high-entropy-unknown-chunk", container || entry.path, start),
            checkId: "unblob-unpack",
            ruleId: "high-entropy-unknown-chunk",
            title: `unidentified chunk with ${bits.toFixed(2)} bits/byte entropy`,
            severity: "medium",
            file: container || entry.path,
            offset: start,
            address: null,
            tool: "unblob",
            toolVersion: tool.version,
            rulesVersion: null,
            inputSha256: containerSha,
            detail: `no handler identified this chunk; measured Shannon entropy ${bits.toFixed(2)} bits/byte over ${String(report.size ?? "?")} byte(s). Encrypted or packed data looks like this, and so does compressed media.`,
          });
        }
      } else if (kind === "ExtractorDependencyNotFoundReport") {
        const deps = Array.isArray(report.dependencies) ? (report.dependencies as unknown[]).join(", ") : "unknown";
        missingDeps.add(deps);
      }
    }
  }

  // unblob reports an unidentified chunk only for some inputs. For every file it examined but
  // could not identify, measure the entropy here: that measurement is what turns "no handler
  // matched" into a policy fact instead of silence.
  for (const rel of reports.map((r) => r.file)) {
    if (identified.has(rel)) continue;
    const abs = join(opts.scanDir, rel);
    if (!existsSync(abs)) continue;
    const bytes = readFileSync(abs);
    if (bytes.length < 512) continue;
    const bits = shannonEntropy(bytes);
    unknownChunks += 1;
    maxEntropy = maxEntropy === null ? bits : Math.max(maxEntropy, bits);
    if (bits >= HIGH_ENTROPY_BITS) {
      highEntropyChunks += 1;
      findings.push({
        id: findingId("unblob-unpack", "high-entropy-unknown-file", rel, 0),
        checkId: "unblob-unpack",
        ruleId: "high-entropy-unknown-file",
        title: `unidentified file with ${bits.toFixed(2)} bits/byte entropy`,
        severity: "medium",
        file: rel,
        offset: 0,
        address: null,
        tool: "unblob",
        toolVersion: tool.version,
        rulesVersion: null,
        inputSha256: createHash("sha256").update(bytes).digest("hex"),
        detail: `no handler identified this file; measured Shannon entropy ${bits.toFixed(2)} bits/byte over ${bytes.length} byte(s). Encrypted or packed data looks like this, and so does compressed media.`,
      });
    }
  }

  const coverage: CheckCoverage = {
    attempted: files.length,
    analysed,
    skipped: [
      ...(aboveFloor.length > maxFiles ? [{ target: `${aboveFloor.length - maxFiles} file(s)`, reason: `not examined: cap of ${maxFiles} files per image reached` }] : []),
      ...(belowFloor > 0 ? [{ target: `${belowFloor} file(s)`, reason: `smaller than the ${floor}-byte floor, so not handed to unblob` }] : []),
      ...[...missingDeps].map((dep) => ({ target: dep, reason: "extractor dependency is not installed, so that format was not unpacked" })),
    ],
    failed,
  };

  const facts = summarize(findings);
  const status: CheckResult["status"] =
    coverage.failed.length > 0 && coverage.analysed === 0 ? "error" : coverage.analysed === 0 ? "skipped" : "pass";

  return {
    check: {
      ...base,
      status,
      summary:
        status === "skipped"
          ? "unblob examined nothing, so no container was checked."
          : `unblob ${tool.version ?? "?"} examined ${coverage.analysed} file(s) and unpacked ${archives} container(s) with ${handlers.size} handler(s)` +
            `${unknownChunks ? `; ${unknownChunks} unidentified chunk(s), ${highEntropyChunks} at or above ${HIGH_ENTROPY_BITS} bits/byte` : ""}` +
            `${missingDeps.size ? `; ${missingDeps.size} extractor dependency missing` : ""}.`,
      durationMs: Date.now() - t0,
      facts: {
        ...facts,
        archives,
        extractedFiles,
        handlers: [...handlers].sort(),
        unknownChunks,
        highEntropyChunks,
        maxEntropyBits: maxEntropy,
        missingDependencies: [...missingDeps],
        extractDir,
        coverage,
      },
      evidence: [
        { kind: "command", detail: `${bin} <file> -e <extract dir> --report <report.json> (once per file)` },
        { kind: "coverage", detail: `files examined ${coverage.analysed} of ${coverage.attempted}, containers ${archives}, unknown chunks ${unknownChunks}` },
        ...findings.slice(0, 10).map((f) => ({ kind: "finding", detail: `${f.ruleId} [${f.severity}] ${f.file} @ ${f.offset ?? "?"}` })),
        ...coverage.skipped.map((s) => ({ kind: "skipped", detail: `${s.target}: ${s.reason}` })),
      ],
      outputs: [...reports.slice(0, 20).map((r) => ({ path: r.path })), { path: extractDir }],
      coverage,
      notes: base.notes,
    },
    findings,
    extractDir,
  };
}
