import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, relative } from "node:path";
import type { CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";
import { findingId, summarize, type FindingRecord } from "./refindings.js";

/**
 * YARA-X: the team's own rules, run over the image files. Rules are supplied from a folder, so
 * the organisation decides what "known bad" means instead of inheriting someone's feed.
 *
 * Output contract used here: `yr scan -r --output-format json <rules> <target>` prints
 * `{version, matches: [{rule, file}]}`. Offsets are not in that output, so offset is null and
 * the rule + file + input hash carry the evidence.
 */
export interface YaraRun {
  check: CheckResult;
  findings: FindingRecord[];
}

function rulesVersion(rulesDir: string): string | null {
  if (!existsSync(rulesDir)) return null;
  const hash = createHash("sha256");
  const files = readdirSync(rulesDir, { recursive: true })
    .map(String)
    .filter((f) => f.endsWith(".yar") || f.endsWith(".yara"))
    .sort();
  for (const file of files) {
    hash.update(file);
    hash.update(readFileSync(join(rulesDir, file)));
  }
  return files.length ? `${files.length} rule file(s) sha256:${hash.digest("hex").slice(0, 16)}` : null;
}

export function runYara(opts: {
  scanDir: string;
  /** Extra directories to scan, such as the tree unblob extracted from the image's files. */
  extraDirs?: string[];
  rulesDir: string;
  outDir: string;
  toolsDirs?: string[];
  severityByRule?: Record<string, string>;
  timeoutMs?: number;
}): YaraRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("yr", ["--version"], opts.toolsDirs ?? []);
  const bin = which("yr", opts.toolsDirs ?? []);
  mkdirSync(opts.outDir, { recursive: true });

  const base: CheckResult = {
    id: "yara-rules",
    name: "Organisation YARA rules over the image files (YARA-X)",
    category: "secrets",
    status: "blocked",
    summary: "",
    tool: { name: "yr (yara-x)", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [{ path: opts.scanDir }, { path: opts.rulesDir }],
    outputs: [],
    notes: [
      "Rules come from a folder the team owns; an empty or missing folder means nothing was checked, which is a skipped check and not a pass.",
      "YARA matches are indicators, not proof of malice: a rule can be a heuristic, a false positive or a test fixture.",
      "Nothing is executed; the rules match bytes in files that were written to a temporary directory for the scan.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "YARA-X (yr) is not installed here, so no rule was evaluated. This is a blocked check, not a clean one.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: "yr not found on PATH or in the configured tool directory" }],
      },
      findings: [],
    };
  }
  const rv = rulesVersion(opts.rulesDir);
  if (!rv) {
    return {
      check: {
        ...base,
        status: "skipped",
        summary: `no .yar or .yara file in ${opts.rulesDir}, so no rule was evaluated.`,
        durationMs: Date.now() - t0,
        facts: { rulesDir: opts.rulesDir, rulesVersion: null },
        evidence: [{ kind: "skipped", detail: `rules folder empty or missing: ${opts.rulesDir}` }],
        notes: base.notes,
      },
      findings: [],
    };
  }

  // The extraction tree from unblob is scanned too, so a rule can match a file that only existed
  // inside an archive in the image.
  const dirs = [opts.scanDir, ...(opts.extraDirs ?? []).filter((d) => existsSync(d))];
  const runs = dirs.map((dir) => ({ dir, run: runTool(bin, ["scan", "-r", "--output-format", "json", opts.rulesDir, dir], { timeoutMs: opts.timeoutMs ?? 180_000 }) }));
  const run = runs[0]!.run;
  if (run.code !== 0) {
    return {
      check: {
        ...base,
        status: run.timedOut ? "blocked" : "error",
        summary: `yr exited ${run.code ?? "?"}${run.timedOut ? " after timing out" : ""}; no rule result is available.`,
        durationMs: Date.now() - t0,
        facts: { rulesVersion: rv },
        evidence: [
          { kind: "command", detail: run.command.map((c) => (c === opts.scanDir ? "<scan dir>" : c)).join(" ") },
          { kind: "stderr", detail: tail(run.stderr, 8) || "(empty)" },
        ],
        notes: base.notes,
      },
      findings: [],
    };
  }

  let matches: { rule?: string; file?: string }[] = [];
  for (const { dir, run: r } of runs) {
    if (r.code !== 0) continue;
    try {
      const doc = JSON.parse(r.stdout) as { matches?: { rule?: string; file?: string }[] };
      for (const m of doc.matches ?? []) {
        // Files from an extraction tree are labelled with where they came from.
        matches.push({ rule: m.rule, file: m.file && dir !== opts.scanDir ? `${relative(dir, m.file)} (inside ${basename(dir)})` : m.file });
      }
    } catch {
      /* a directory that produced no JSON simply contributes no matches */
    }
  }

  const findings: FindingRecord[] = matches
    .filter((m) => m.rule && m.file)
    .map((m) => {
      const file = m.file!.startsWith(opts.scanDir) ? relative(opts.scanDir, m.file!) : m.file!.replace(/^\/+/, "");
      const onDisk = join(opts.scanDir, file);
      const sha = existsSync(onDisk) ? createHash("sha256").update(readFileSync(onDisk)).digest("hex") : null;
      const severity = opts.severityByRule?.[m.rule!] ?? "medium";
      return {
        id: findingId("yara-rules", m.rule!, file, null),
        checkId: "yara-rules",
        ruleId: m.rule!,
        title: `YARA rule ${m.rule} matched`,
        severity: severity === "critical" || severity === "high" || severity === "low" || severity === "info" ? severity : "medium",
        file,
        offset: null,
        address: null,
        tool: "yr",
        toolVersion: tool.version,
        rulesVersion: rv,
        inputSha256: sha,
        detail: "matched by an organisation rule; treat as an indicator and review the file",
      } as FindingRecord;
    });

  const facts = summarize(findings);
  const check: CheckResult = {
    ...base,
    status: "pass",
    summary: `YARA-X ${tool.version ?? "?"} ran ${rv} over the image files: ${findings.length} match(es).`,
    durationMs: Date.now() - t0,
    facts: { ...facts, rulesDir: opts.rulesDir, rulesVersion: rv },
    evidence: [
      { kind: "command", detail: run.command.map((c) => (c === opts.scanDir ? "<scan dir>" : c)).join(" ") },
      { kind: "rules", detail: rv },
      ...findings.slice(0, 10).map((f) => ({ kind: "match", detail: `${f.ruleId} at ${f.file}` })),
    ],
    notes: base.notes,
  };
  return { check, findings };
}
