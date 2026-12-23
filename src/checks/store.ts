import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CheckBundle, CheckResult } from "./model.js";
import type { VulnMatch } from "./grype.js";
import type { SecretFinding } from "./gitleaks.js";
import type { Comparison, Finding } from "../analyze.js";

export class CheckStore {
  constructor(private dir: string) {
    mkdirSync(dir, { recursive: true });
  }

  private file(imageId: string): string {
    return join(this.dir, `${imageId.replace(/^sha256:/, "")}.json`);
  }

  save(bundle: CheckBundle): void {
    writeFileSync(this.file(bundle.imageId), JSON.stringify(bundle, null, 2) + "\n", "utf8");
  }

  get(imageId: string): CheckBundle | undefined {
    const path = this.file(imageId);
    if (!existsSync(path)) return undefined;
    return JSON.parse(readFileSync(path, "utf8")) as CheckBundle;
  }

  all(): Map<string, CheckBundle> {
    const out = new Map<string, CheckBundle>();
    if (!existsSync(this.dir)) return out;
    for (const name of readdirSync(this.dir).filter((n) => n.endsWith(".json")).sort()) {
      const bundle = JSON.parse(readFileSync(join(this.dir, name), "utf8")) as CheckBundle;
      out.set(bundle.imageId, bundle);
    }
    return out;
  }
}

/** Vulnerability data lives beside the check bundle so reports do not need to re-scan. */
export interface VulnData {
  imageId: string;
  matches: VulnMatch[];
  dbBuilt: string | null;
  dbAgeDays: number | null;
  threshold: string;
}

export interface SecretData {
  imageId: string;
  findings: SecretFinding[];
}

export function vulnStore(dir: string): {
  save(data: VulnData): void;
  get(imageId: string): VulnData | undefined;
} {
  mkdirSync(dir, { recursive: true });
  const file = (id: string) => join(dir, `${id.replace(/^sha256:/, "")}.vulns.json`);
  return {
    save(data) {
      writeFileSync(file(data.imageId), JSON.stringify(data, null, 2) + "\n", "utf8");
    },
    get(imageId) {
      const p = file(imageId);
      return existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as VulnData) : undefined;
    },
  };
}

export interface VulnDiff {
  baselineTotal: number;
  candidateTotal: number;
  introduced: VulnMatch[];
  resolved: VulnMatch[];
  persisting: VulnMatch[];
  baselineAvailable: boolean;
}

const vkey = (m: VulnMatch) => `${m.id}|${m.package}`;

export function diffVulnerabilities(base: VulnMatch[] | null, cand: VulnMatch[]): VulnDiff {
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
export function extraFindings(opts: {
  diff: VulnDiff;
  secrets: SecretFinding[];
  secretsBlocking: boolean;
  dbAgeDays: number | null;
}): Finding[] {
  const out: Finding[] = [];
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

export function mergeFindings(base: Comparison, extra: Finding[]): Comparison {
  const findings = [...base.findings, ...extra];
  const verdict: Comparison["verdict"] = findings.some((f) => f.severity === "blocking")
    ? "blocking"
    : findings.some((f) => f.severity === "advisory")
      ? "attention"
      : "clean";
  return { ...base, findings, verdict, exitCode: verdict === "blocking" ? 2 : 0 };
}

export function summarizeChecks(checks: CheckResult[]): Record<string, number> {
  const out: Record<string, number> = { pass: 0, fail: 0, blocked: 0, absent: 0, error: 0, skipped: 0 };
  for (const c of checks) out[c.status] = (out[c.status] ?? 0) + 1;
  return out;
}
