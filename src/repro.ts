import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readImageArchive } from "./archive.js";
import type { CheckBundle, CheckResult } from "./checks/model.js";
import { runBlint } from "./checks/blint.js";
import { runYara } from "./checks/yara.js";
import { runCapa, pickCapaTargets } from "./checks/capa.js";
import { runUnblob } from "./checks/unblob.js";
import { runMalcontent } from "./checks/malcontent.js";
import { materializeFilesystem, cleanupMaterialized } from "./checks/materialize.js";
import type { FindingRecord } from "./checks/refindings.js";
import { which } from "./checks/run.js";

/**
 * Reproduce one finding.
 *
 * The point of a delivered report is that a reader can test it. `rbx repro <finding-id>` takes the
 * id exactly as it appears in the report, re-runs only the check that produced it against the same
 * archive, and compares the result - including the things that drift under you: the tool version,
 * the rules hash, the input file's hash.
 *
 * What it will not do is pretend. If the tool that produced the finding is not installed here, the
 * answer is "cannot reproduce here: capa absent", never "reproduced".
 */

export type ReproOutcome = "reproduced" | "changed" | "absent" | "cannot-run";

export interface ReproDrift {
  field: string;
  then: string;
  now: string;
}

export interface ReproResult {
  findingId: string;
  checkId: string;
  checkName: string | null;
  outcome: ReproOutcome;
  /** Why it could not run, or what changed. Empty when the finding reproduced exactly. */
  reasons: string[];
  drift: ReproDrift[];
  original: { ruleId: string; file: string; severity: string; offset: number | null; address: string | null; inputSha256: string | null } | null;
  current: { ruleId: string; file: string; severity: string; offset: number | null; address: string | null; inputSha256: string | null } | null;
  /** The check's own status on the re-run, so a blocked re-run is visible as blocked. */
  checkStatus: string | null;
  coverage: { attempted: number; analysed: number; skipped: number; failed: number } | null;
  toolVersions: ReproDrift[];
  command: string;
  notes: string[];
}

const RE_CHECKS = new Set(["unblob-unpack", "blint-binaries", "yara-rules", "capa-capabilities", "malcontent-capabilities"]);

/** Split `checkId:ruleId:file:offset` back into its parts. The file may itself contain colons. */
export function parseFindingId(findingId: string): { checkId: string; ruleId: string; file: string; offset: number | null } | null {
  const first = findingId.indexOf(":");
  if (first < 0) return null;
  const checkId = findingId.slice(0, first);
  const rest = findingId.slice(first + 1);
  const last = rest.lastIndexOf(":");
  if (last < 0) return null;
  const offsetPart = rest.slice(last + 1);
  const middle = rest.slice(0, last);
  const second = middle.indexOf(":");
  if (second < 0) return null;
  return {
    checkId,
    ruleId: middle.slice(0, second),
    file: middle.slice(second + 1),
    offset: offsetPart === "-" ? null : Number(offsetPart),
  };
}

/** The id a report shows for a finding, built the same way everywhere. */
export function findingIdFor(checkId: string, ruleId: string, file: string, offset: number | null): string {
  return `${checkId}:${ruleId}:${file}:${offset ?? "-"}`;
}

function loadBundle(path: string): CheckBundle {
  return JSON.parse(readFileSync(path, "utf8")) as CheckBundle;
}

function bundlePaths(from: string): string[] {
  if (!existsSync(from)) return [];
  if (from.endsWith(".json")) return [from];
  return readdirSync(from)
    .filter((f) => f.endsWith(".json"))
    .map((f) => join(from, f));
}

/** A checks directory holds one bundle per image; find the one this finding came from. */
function findInBundles(
  from: string,
  parsed: { checkId: string; ruleId: string; file: string; offset: number | null },
  preferImageId?: string,
): { bundle: CheckBundle; check: CheckResult; item: { rule: string; file: string; severity: string; offset: number | null; address: string | null; input_sha256: string | null } } | null {
  const candidates: { bundle: CheckBundle; check: CheckResult; item: { rule: string; file: string; severity: string; offset: number | null; address: string | null; input_sha256: string | null } }[] = [];
  for (const path of bundlePaths(from)) {
    let bundle: CheckBundle;
    try {
      bundle = loadBundle(path);
    } catch {
      continue;
    }
    const check = bundle.checks.find((c) => c.id === parsed.checkId);
    if (!check) continue;
    const items = (check.facts.items as { rule: string; file: string; severity: string; offset: number | null; address: string | null; input_sha256: string | null }[] | undefined) ?? [];
    const item = items.find((i) => i.rule === parsed.ruleId && i.file === parsed.file && (i.offset ?? null) === parsed.offset);
    if (item) candidates.push({ bundle, check, item });
  }
  // The same rule can fire on several releases; the archive in front of the reader decides which
  // bundle this id belongs to.
  return candidates.find((c) => c.bundle.imageId === preferImageId) ?? candidates[0] ?? null;
}

function asItem(f: FindingRecord) {
  return {
    ruleId: f.ruleId,
    file: f.file,
    severity: f.severity,
    offset: f.offset,
    address: f.address,
    inputSha256: f.inputSha256,
  };
}

export function runRepro(opts: {
  findingId: string;
  /** The bundle the report came from: a checks directory or one bundle file. */
  from: string;
  /** The archive that bundle was produced from. */
  archivePath: string;
  toolsDirs?: string[];
  yaraRulesDir?: string;
  capaRulesDir?: string;
  perBinaryMs?: number;
}): ReproResult {
  const parsed = parseFindingId(opts.findingId);
  const base: ReproResult = {
    findingId: opts.findingId,
    checkId: parsed?.checkId ?? "",
    checkName: null,
    outcome: "cannot-run",
    reasons: [],
    drift: [],
    original: null,
    current: null,
    checkStatus: null,
    coverage: null,
    toolVersions: [],
    command: `rbx repro '${opts.findingId}' --archive ${opts.archivePath} --from ${opts.from}`,
    notes: [],
  };

  if (!parsed) {
    return { ...base, reasons: ["the finding id is not in the form check:rule:file:offset"] };
  }
  if (!RE_CHECKS.has(parsed.checkId)) {
    return {
      ...base,
      reasons: [
        `'${parsed.checkId}' is not one of the checks this command can re-run (${[...RE_CHECKS].join(", ")}).`,
        "Core checks (SBOM, advisories, secrets, provenance, policy) are re-run by running the whole check chain again.",
      ],
    };
  }

  // The archive the reader handed us decides which bundle this finding came from.
  let archiveImageId: string | null = null;
  if (existsSync(opts.archivePath)) {
    try {
      archiveImageId = readImageArchive(opts.archivePath, readFileSync(opts.archivePath)).imageId;
    } catch {
      archiveImageId = null;
    }
  }
  const found = findInBundles(opts.from, parsed, archiveImageId ?? undefined);
  if (!found) {
    return {
      ...base,
      reasons: [
        `no bundle in ${opts.from} contains ${parsed.ruleId} in ${parsed.file} for the ${parsed.checkId} check.`,
        "Check the id against the report, or point --from at the checks directory that report was built from.",
      ],
    };
  }
  const { bundle, check, item: originalItem } = found;
  base.checkName = check.name ?? null;
  base.original = {
    ruleId: originalItem.rule,
    file: originalItem.file,
    severity: originalItem.severity,
    offset: originalItem.offset ?? null,
    address: originalItem.address ?? null,
    inputSha256: originalItem.input_sha256 ?? null,
  };

  if (!existsSync(opts.archivePath)) {
    return { ...base, reasons: [`the archive this bundle was produced from is not here: ${opts.archivePath}`] };
  }

  const toolsDirs = opts.toolsDirs ?? [];
  const toolName: Record<string, string> = {
    "unblob-unpack": "unblob",
    "blint-binaries": "blint",
    "yara-rules": "yr",
    "capa-capabilities": "capa",
    "malcontent-capabilities": "malcontent",
  };
  const needed = toolName[parsed.checkId]!;
  if (which(needed, toolsDirs) === null && !(parsed.checkId === "yara-rules" && which("yr", toolsDirs))) {
    return {
      ...base,
      reasons: [
        `cannot reproduce here: ${needed} is not installed on this machine.`,
        `The finding stays as reported; this command will not call it reproduced without the tool that produced it.`,
      ],
      notes: [`install ${needed} (see re-pack/README.md), then run the same command again`],
    };
  }

  if (archiveImageId && bundle.imageId !== archiveImageId) {
    base.drift.push({ field: "archive image id", then: bundle.imageId, now: archiveImageId });
  }

  const raw = readFileSync(opts.archivePath);
  const archive = readImageArchive(opts.archivePath, raw);
  const work = mkdtempSync(join(tmpdir(), "rbx-repro-"));
  const scan = materializeFilesystem(archive);
  let findings: FindingRecord[] = [];
  let result: CheckResult;
  try {
    switch (parsed.checkId) {
      case "unblob-unpack": {
        const run = runUnblob({ scanDir: scan.dir, outDir: join(work, "unblob"), toolsDirs });
        findings = run.findings;
        result = run.check;
        break;
      }
      case "blint-binaries": {
        const run = runBlint({ scanDir: scan.dir, outDir: join(work, "blint"), toolsDirs });
        findings = run.findings;
        result = run.check;
        break;
      }
      case "yara-rules": {
        const run = runYara({
          scanDir: scan.dir,
          rulesDir: opts.yaraRulesDir ?? join(process.cwd(), "rules", "yara"),
          outDir: join(work, "yara"),
          toolsDirs,
        });
        findings = run.findings;
        result = run.check;
        break;
      }
      case "capa-capabilities": {
        // The same targeting rule as the original run: whatever blint flags is what capa reads.
        const blint = runBlint({ scanDir: scan.dir, outDir: join(work, "blint-for-capa"), toolsDirs });
        const targets = pickCapaTargets(scan.dir, blint.findings.map((f) => ({ file: f.file, severity: f.severity, reason: `blint ${f.ruleId}` })));
        const run = runCapa({
          scanDir: scan.dir,
          targets,
          rulesDir: opts.capaRulesDir ?? join(process.cwd(), "re-pack", "rules", "capa"),
          outDir: join(work, "capa"),
          toolsDirs,
          perBinaryMs: opts.perBinaryMs,
        });
        findings = run.findings;
        result = run.check;
        break;
      }
      default: {
        const run = runMalcontent({ scanDir: scan.dir, outDir: join(work, "malcontent"), toolsDirs });
        findings = run.findings;
        result = run.check;
      }
    }
  } finally {
    cleanupMaterialized(scan);
    try {
      rmSync(work, { recursive: true, force: true });
    } catch {
      /* the temp directory is in the OS temp area either way */
    }
  }

  base.checkStatus = result.status;
  base.coverage = result.coverage
    ? {
        attempted: result.coverage.attempted,
        analysed: result.coverage.analysed,
        skipped: result.coverage.skipped.length,
        failed: result.coverage.failed.length,
      }
    : null;

  // Drift that matters even when the finding reproduces: the reader has to know whether they are
  // comparing like with like.
  const thenVersion = (check.tool.version ?? "unknown") as string;
  const nowVersion = (result.tool.version ?? "unknown") as string;
  if (thenVersion !== nowVersion) base.toolVersions.push({ field: "tool version", then: thenVersion, now: nowVersion });
  const thenRules = String((check.facts.rulesVersion as string | null) ?? "none");
  const nowRules = String((result.facts.rulesVersion as string | null) ?? "none");
  if (thenRules !== nowRules) base.drift.push({ field: "rules version", then: thenRules, now: nowRules });
  const thenDb = (check.facts.dbAgeDays as number | null | undefined) ?? null;
  const nowDb = (result.facts.dbAgeDays as number | null | undefined) ?? null;
  if (thenDb !== nowDb) base.drift.push({ field: "advisory db age (days)", then: String(thenDb ?? "unknown"), now: String(nowDb ?? "unknown") });

  const match = findings.find((f) => f.ruleId === parsed.ruleId && f.file === parsed.file);
  if (!match) {
    return {
      ...base,
      outcome: result.status === "blocked" || result.status === "skipped" ? "cannot-run" : "absent",
      reasons:
        result.status === "blocked" || result.status === "skipped"
          ? [`the re-run of ${parsed.checkId} was ${result.status}: ${result.summary}`]
          : [
              `the re-run of ${parsed.checkId} did not produce this finding.`,
              `The check itself ran (${result.status}, ${findings.length} finding(s)), so the finding no longer reproduces against this archive.`,
            ],
    };
  }

  base.current = asItem(match);
  if (match.inputSha256 && base.original.inputSha256 && match.inputSha256 !== base.original.inputSha256) {
    base.drift.push({ field: "input file sha256", then: base.original.inputSha256, now: match.inputSha256 });
  }
  if (match.severity !== base.original.severity) {
    base.drift.push({ field: "severity", then: base.original.severity, now: match.severity });
  }
  if ((match.offset ?? null) !== base.original.offset) {
    base.drift.push({ field: "offset", then: String(base.original.offset ?? "-"), now: String(match.offset ?? "-") });
  }

  const changed = base.drift.length > 0;
  return {
    ...base,
    outcome: changed ? "changed" : "reproduced",
    reasons: changed ? base.drift.map((d) => `${d.field} changed: ${d.then} -> ${d.now}`) : [],
  };
}

/** Human-readable lines for the CLI. */
export function formatRepro(r: ReproResult): string[] {
  const out: string[] = [];
  const label: Record<ReproOutcome, string> = {
    reproduced: "REPRODUCED",
    changed: "REPRODUCED WITH DRIFT",
    absent: "NOT REPRODUCED",
    "cannot-run": "CANNOT REPRODUCE HERE",
  };
  out.push(`${label[r.outcome]}  ${r.findingId}`);
  if (r.checkName) out.push(`  check    ${r.checkId} - ${r.checkName}`);
  if (r.checkStatus) out.push(`  re-run   ${r.checkStatus}${r.coverage ? ` (attempted ${r.coverage.attempted}, analysed ${r.coverage.analysed}, skipped ${r.coverage.skipped}, failed ${r.coverage.failed})` : ""}`);
  if (r.original) out.push(`  original ${r.original.ruleId} in ${r.original.file} [${r.original.severity}]`);
  if (r.current) out.push(`  now      ${r.current.ruleId} in ${r.current.file} [${r.current.severity}]`);
  for (const reason of r.reasons) out.push(`  - ${reason}`);
  for (const d of r.toolVersions) out.push(`  ! ${d.field}: ${d.then} -> ${d.now}`);
  for (const n of r.notes) out.push(`  note: ${n}`);
  out.push(`  command  ${r.command}`);
  return out;
}

/** Exit code for CI: 0 reproduced exactly, 3 drift, 4 absent, 5 could not run. */
export function reproExitCode(outcome: ReproOutcome): number {
  return outcome === "reproduced" ? 0 : outcome === "changed" ? 3 : outcome === "absent" ? 4 : 5;
}
