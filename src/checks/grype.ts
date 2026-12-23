import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Negligible" | "Unknown";

export interface VulnMatch {
  id: string;
  package: string;
  version: string;
  type: string;
  severity: Severity;
  fixedIn: string[];
  dataSource?: string;
  matchType?: string;
  purl?: string;
}

export interface DbInfo {
  path: string | null;
  schema: string | null;
  built: string | null;
  status: string | null;
  ageDays: number | null;
  source: string | null;
}

export interface GrypeRun {
  check: CheckResult;
  matches: VulnMatch[];
  db: DbInfo;
}

export type VulnThreshold = "none" | "critical" | "high";

const ORDER: Record<Severity, number> = { Critical: 5, High: 4, Medium: 3, Low: 2, Negligible: 1, Unknown: 0 };

export function severityCounts(matches: VulnMatch[]): Record<Severity, number> {
  const out: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 };
  for (const m of matches) out[m.severity] = (out[m.severity] ?? 0) + 1;
  return out;
}

/** Parse `grype db status` output. The dates are the scanner's own claim about its data. */
export function readDbInfo(bin: string, env: Record<string, string>): DbInfo {
  const run = runTool(bin, ["db", "status"], { timeoutMs: 120_000, env });
  const text = `${run.stdout}\n${run.stderr}`;
  const field = (name: string): string | null => {
    const m = new RegExp(`^\\s*${name}:\\s*(.+)$`, "im").exec(text);
    return m?.[1]?.trim() ?? null;
  };
  const built = field("Built");
  let ageDays: number | null = null;
  if (built) {
    const t = Date.parse(built);
    if (!Number.isNaN(t)) ageDays = Math.floor((Date.now() - t) / 86_400_000);
  }
  const parsedStatus = field("Status");
  return {
    path: field("Path"),
    schema: field("Schema"),
    built,
    // No parsable status is recorded as "unknown" rather than as a missing field: a reader
    // must be able to tell "the database is fine" from "we could not read its metadata".
    status: parsedStatus ?? (built ? "valid" : "unknown"),
    ageDays,
    source: field("From"),
  };
}

export function runGrype(opts: {
  archivePath: string;
  archiveFormat: "docker-save" | "oci-layout";
  sbomPath: string | null;
  outDir: string;
  toolsDirs?: string[];
  threshold?: VulnThreshold;
  timeoutMs?: number;
}): GrypeRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("grype", ["version"], opts.toolsDirs ?? []);
  const bin = which("grype", opts.toolsDirs ?? []);
  mkdirSync(opts.outDir, { recursive: true });
  const outPath = join(opts.outDir, "grype.json");
  const threshold = opts.threshold ?? "none";

  const base: CheckResult = {
    id: "grype-vulns",
    name: "Known vulnerabilities for the catalogued packages (Grype)",
    category: "vulnerability",
    status: "blocked",
    summary: "",
    tool: { name: "grype", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: { threshold },
    evidence: [],
    inputs: opts.sbomPath ? [{ path: opts.sbomPath }] : [{ path: opts.archivePath }],
    outputs: [],
    notes: [
      "A match means the package version appears in an advisory database; it is not proof that the code path is reachable or exploitable.",
      "Scanned offline against one database snapshot; the snapshot date is recorded so a stale result can be told apart from a clean one.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "grype is not installed here, so no advisory matching was performed. This is a blocked check, not a clean result.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: "grype not found on PATH or in the configured tool directory" }],
      },
      matches: [],
      db: { path: null, schema: null, built: null, status: "unavailable", ageDays: null, source: null },
    };
  }

  const env = { GRYPE_DB_AUTO_UPDATE: "false" };
  const db = readDbInfo(bin, env);
  if (db.status && db.status.toLowerCase() !== "valid") {
    return {
      check: {
        ...base,
        summary: `the local vulnerability database is ${db.status}; no matching was attempted. This is a blocked check, not a clean result.`,
        durationMs: Date.now() - t0,
        facts: { threshold, db },
        evidence: [{ kind: "database", detail: `grype db status reports ${db.status}` }],
      },
      matches: [],
      db,
    };
  }

  const target = opts.sbomPath ? `sbom:${opts.sbomPath}` : opts.archiveFormat === "oci-layout" ? `oci-archive:${opts.archivePath}` : `docker-archive:${opts.archivePath}`;
  const run = runTool(bin, [target, "-o", `json=${outPath}`, "-q"], { timeoutMs: opts.timeoutMs ?? 300_000, env });

  if (run.code !== 0 || !existsSync(outPath)) {
    return {
      check: {
        ...base,
        status: run.timedOut ? "blocked" : "error",
        summary: `grype exited ${run.code ?? "without a status"}${run.timedOut ? " (timed out)" : ""}; no match data was produced.`,
        durationMs: Date.now() - t0,
        facts: { threshold, db },
        evidence: [
          { kind: "command", detail: run.command.join(" ") },
          { kind: "stderr", detail: tail(run.stderr, 8) || "(empty)" },
        ],
      },
      matches: [],
      db,
    };
  }

  const bytes = readFileSync(outPath);
  const doc = JSON.parse(bytes.toString("utf8")) as {
    matches?: {
      vulnerability?: { id?: string; severity?: string; fix?: { versions?: string[] }; dataSource?: string };
      artifact?: { name?: string; version?: string; type?: string; purl?: string };
      matchDetails?: { type?: string }[];
    }[];
  };
  const matches: VulnMatch[] = (doc.matches ?? [])
    .filter((m) => m.vulnerability?.id && m.artifact?.name)
    .map((m) => ({
      id: m.vulnerability!.id!,
      package: m.artifact!.name!,
      version: m.artifact!.version ?? "",
      type: m.artifact!.type ?? "",
      severity: ((m.vulnerability!.severity ?? "Unknown") as Severity),
      fixedIn: m.vulnerability!.fix?.versions ?? [],
      dataSource: m.vulnerability!.dataSource,
      matchType: m.matchDetails?.[0]?.type,
      purl: m.artifact!.purl,
    }));

  const counts = severityCounts(matches);
  const fixable = matches.filter((m) => m.fixedIn.length > 0).length;
  const sbomSha = opts.sbomPath && existsSync(opts.sbomPath) ? createHash("sha256").update(readFileSync(opts.sbomPath)).digest("hex") : null;
  const blockedByPolicy =
    threshold === "critical" ? counts.Critical > 0 : threshold === "high" ? counts.Critical + counts.High > 0 : false;
  const dbStale = db.ageDays !== null && db.ageDays > 7;
  const dbUnknown = db.status === "unknown" || db.built === null;

  const check: CheckResult = {
    ...base,
    status: blockedByPolicy ? "fail" : "pass",
    summary:
      matches.length === 0
        ? `no advisories matched the catalogued packages against database built ${db.built ?? "unknown"}.`
        : `${matches.length} advisory match(es): ${counts.Critical} critical, ${counts.High} high, ${counts.Medium} medium, ${counts.Low} low, ${counts.Negligible} negligible; ${fixable} have a published fix.${dbUnknown ? " Database metadata could not be read, so the snapshot date is unknown." : ""}`,
    durationMs: Date.now() - t0,
    facts: {
      threshold,
      blockedByPolicy,
      matches: matches.length,
      fixable,
      bySeverity: counts,
      db,
      dbStale,
      dbUnknown,
      target,
      ...(sbomSha ? { sbomSha256: sbomSha } : {}),
    },
    evidence: [
      { kind: "command", detail: run.command.join(" ") },
      { kind: "database", detail: `schema ${db.schema ?? "?"} built ${db.built ?? "unknown"}${db.ageDays !== null ? ` (${db.ageDays} day(s) old)` : ""}` },
      ...(sbomSha ? [{ kind: "input", detail: `scanned the SBOM sha256 ${sbomSha.slice(0, 16)}... produced by the syft check` }] : [{ kind: "input", detail: "scanned the archive directly (no SBOM available)" }]),
      ...(dbUnknown
        ? [{ kind: "database", detail: "the database metadata could not be read (grype db status returned nothing usable), so the snapshot date is unknown" }]
        : []),
    ],
    outputs: [{ path: outPath, sha256: createHash("sha256").update(bytes).digest("hex") }],
    notes: [
      ...base.notes,
      `Severity threshold for this check: ${threshold}${threshold === "none" ? " (advisory only; the release decision does not turn on vulnerability counts)" : ""}.`,
    ],
  };
  return { check, matches, db };
}

export function sortBySeverity(matches: VulnMatch[]): VulnMatch[] {
  return [...matches].sort((a, b) => ORDER[b.severity] - ORDER[a.severity] || a.package.localeCompare(b.package) || a.id.localeCompare(b.id));
}
