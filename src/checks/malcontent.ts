import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which, type ToolRun } from "./run.js";
import { findingId, normalizeSeverity, summarize, type FindingRecord } from "./refindings.js";

/**
 * malcontent: capability and behaviour indicators in files, plus a differential mode against a
 * baseline. Static only: it reads file content, it does not run the program.
 *
 * IMPORTANT — status of this adapter. The upstream project publishes no Linux binary release and
 * there is no Go toolchain in this environment, so the real binary could not be installed or run
 * here. The adapter is written against malcontent's documented interface:
 *
 *     malcontent scan <dir> --format json
 *     {"files":[{"path":"...","risks":[{"rule":"...","severity":"..."}]}]}
 *
 * It also accepts the map-shaped variant `{"files":{"<path>":{"risks":[...]}}}`. The parser and
 * the check contract are exercised by tests with a fixture document; the wiring to the real
 * binary is marked UNTESTED in the check's own notes, and with no binary present the check is
 * blocked rather than passed. Treat this as an integration waiting for the real tool, not as a
 * verified scanner.
 */
export interface MalcontentRun {
  check: CheckResult;
  findings: FindingRecord[];
}

type Runner = (args: string[], timeoutMs: number) => ToolRun;

export interface MalcontentRisk {
  rule?: string;
  rule_id?: string;
  id?: string;
  severity?: string;
  description?: string;
  offset?: number;
  address?: string;
}

export interface MalcontentDocument {
  files?:
    | { path?: string; risks?: MalcontentRisk[] }[]
    | Record<string, { risks?: MalcontentRisk[] }>;
  risks?: MalcontentRisk[];
}

export function parseMalcontent(doc: MalcontentDocument): { file: string; risk: MalcontentRisk }[] {
  const out: { file: string; risk: MalcontentRisk }[] = [];
  const files = doc.files;
  if (Array.isArray(files)) {
    for (const entry of files) {
      const file = entry.path ?? "";
      for (const risk of entry.risks ?? []) out.push({ file, risk });
    }
  } else if (files && typeof files === "object") {
    for (const [file, entry] of Object.entries(files)) {
      for (const risk of entry?.risks ?? []) out.push({ file, risk });
    }
  }
  for (const risk of doc.risks ?? []) out.push({ file: risk.description ?? "", risk });
  return out;
}

export function runMalcontent(opts: {
  scanDir: string;
  outDir: string;
  toolsDirs?: string[];
  runner?: Runner;
  timeoutMs?: number;
}): MalcontentRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("malcontent", ["--version"], opts.toolsDirs ?? []);
  const bin = which("malcontent", opts.toolsDirs ?? []);
  mkdirSync(opts.outDir, { recursive: true });
  const outPath = join(opts.outDir, "malcontent.json");

  const base: CheckResult = {
    id: "malcontent-capabilities",
    name: "Capability and behaviour indicators (malcontent)",
    category: "inventory",
    status: "blocked",
    summary: "",
    tool: { name: "malcontent", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [{ path: opts.scanDir }],
    outputs: [],
    notes: [
      "Static only: malcontent reads file content and never executes the program it describes.",
      "INTEGRATION UNTESTED: no malcontent binary is available in this environment, so this adapter has only been exercised against a fixture document of the documented output shape.",
      "A capability match is an indicator that a file can do something (spawn a shell, open a socket, read a credential path). Many legitimate tools match.",
    ],
  };

  if (!bin && !opts.runner) {
    return {
      check: {
        ...base,
        summary: "malcontent is not installed here and no Linux release binary exists to install, so nothing was analysed. This is a blocked check, not a clean one.",
        facts: { untestedAgainstRealBinary: true },
        durationMs: Date.now() - t0,
        evidence: [
          { kind: "blocked", detail: "malcontent not found on PATH or in the configured tool directory" },
          { kind: "blocked", detail: "upstream publishes no Linux binary release; integration is written against the documented interface and marked untested" },
        ],
      },
      findings: [],
    };
  }

  const args = ["scan", opts.scanDir, "--format", "json"];
  const run = opts.runner ? opts.runner(args, opts.timeoutMs ?? 180_000) : runTool(bin!, args, { timeoutMs: opts.timeoutMs ?? 180_000 });
  let doc: MalcontentDocument | null = null;
  const text = run.stdout?.trim() ?? "";
  if (text.startsWith("{")) {
    try {
      doc = JSON.parse(text) as MalcontentDocument;
    } catch {
      doc = null;
    }
  }
  if (!doc) {
    return {
      check: {
        ...base,
        status: run.timedOut ? "blocked" : "error",
        summary: `malcontent produced no parsable JSON (exit ${run.code ?? "?"}); nothing can be said about the files.`,
        durationMs: Date.now() - t0,
        evidence: [
          { kind: "command", detail: args.join(" ") },
          { kind: "output", detail: tail(run.stderr || run.stdout || "", 8) || "(empty)" },
        ],
        notes: base.notes,
      },
      findings: [],
    };
  }

  const entries = parseMalcontent(doc);
  const findings: FindingRecord[] = entries.map(({ file, risk }) => {
    const rel = file.startsWith(opts.scanDir) ? relative(opts.scanDir, file) : file.replace(/^\/+/, "");
    const ruleId = risk.rule ?? risk.rule_id ?? risk.id ?? "unknown-rule";
    const onDisk = join(opts.scanDir, rel);
    const sha = existsSync(onDisk) ? createHash("sha256").update(readFileSync(onDisk)).digest("hex") : null;
    return {
      id: findingId("malcontent-capabilities", ruleId, rel, risk.offset ?? null),
      checkId: "malcontent-capabilities",
      ruleId,
      title: risk.description ?? `capability ${ruleId}`,
      severity: normalizeSeverity(risk.severity),
      file: rel,
      offset: typeof risk.offset === "number" ? risk.offset : null,
      address: risk.address ?? null,
      tool: "malcontent",
      toolVersion: tool.version,
      rulesVersion: null,
      inputSha256: sha,
      detail: risk.description ?? "",
    } as FindingRecord;
  });

  const facts = summarize(findings);
  const check: CheckResult = {
    ...base,
    status: findings.length === 0 ? "pass" : "pass",
    summary:
      findings.length === 0
        ? "malcontent reported no capability indicator for the scanned files."
        : `malcontent reported ${findings.length} capability indicator(s) across ${new Set(findings.map((f) => f.file)).size} file(s).`,
    durationMs: Date.now() - t0,
    facts: { ...facts, untestedAgainstRealBinary: !bin },
    evidence: [
      { kind: "command", detail: args.join(" ") },
      ...findings.slice(0, 10).map((f) => ({ kind: "match", detail: `${f.ruleId} [${f.severity}] ${f.file}${f.offset !== null ? `@${f.offset}` : ""}` })),
      ...(bin ? [] : [{ kind: "note", detail: "adapter exercised only against a fixture document; the real binary was never available" }]),
    ],
    outputs: [],
    notes: base.notes,
  };
  return { check, findings };
}
